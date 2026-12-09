//! Linux UHID (`CTAPHID`) transport exposing [`SharedFidoApplet`] as a virtual
//! USB HID FIDO2 security key via `/dev/uhid`.
//!
//! The pure-Rust CTAPHID framing and command state machine (`CtapHidHandler`)
//! is decoupled from `/dev/uhid` I/O (`UhidDevice`) so packet-level protocol
//! behavior can be unit-tested without `/dev/uhid`.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tracing::{debug, error, info, warn};

use crate::SharedFidoApplet;

/// USB Vendor ID advertised by the virtual UHID device (`pid.codes`).
pub const VENDOR_ID: u32 = 0x1209;

/// USB Product ID advertised by the virtual UHID device.
pub const PRODUCT_ID: u32 = 0x5F7C;

/// Device name advertised to the Linux HID subsystem.
const DEVICE_NAME: &str = "sftcrd FIDO2";

/// Standard 34-byte FIDO Alliance HID Report Descriptor.
///
/// Usage Page `0xF1D0` (FIDO Alliance), Usage `0x01` (CTAP HID Authenticator
/// Device), with 64-byte Input and Output reports and no Report ID item.
const FIDO_HID_REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance, 0xF1D0)
    0x09, 0x01, // Usage (CTAP HID Authenticator Device)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64 bytes)
    0x81, 0x02, //   Input (Data, Var, Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8 bits)
    0x95, 0x40, //   Report Count (64 bytes)
    0x91, 0x02, //   Output (Data, Var, Abs)
    0xC0, // End Collection
];

/// CTAPHID packet size in bytes (full-speed USB HID report).
const HID_REPORT_SIZE: usize = 64;
/// Initialization packet header size (4-byte CID + 1-byte CMD + 2-byte BCNT).
const INIT_HEADER_SIZE: usize = 7;
/// Maximum payload bytes carried in an initialization packet.
const INIT_DATA_SIZE: usize = HID_REPORT_SIZE - INIT_HEADER_SIZE;
/// Continuation packet header size (4-byte CID + 1-byte SEQ).
const CONT_HEADER_SIZE: usize = 5;
/// Maximum payload bytes carried in a continuation packet.
const CONT_DATA_SIZE: usize = HID_REPORT_SIZE - CONT_HEADER_SIZE;
/// Maximum CTAPHID message payload length (`57 + 128 * 59`).
const MAX_PAYLOAD_LEN: usize = INIT_DATA_SIZE + 128 * CONT_DATA_SIZE;

/// Bit 7 of the command/sequence byte marks an initialization packet.
const TYPE_INIT: u8 = 0x80;

/// CTAPHID protocol version reported in `CTAPHID_INIT` responses.
const CTAPHID_PROTOCOL_VERSION: u8 = 2;
/// Capability flag: authenticator supports `CTAPHID_WINK`.
const CAPABILITY_WINK: u8 = 0x01;
/// Capability flag: authenticator supports `CTAPHID_CBOR`.
const CAPABILITY_CBOR: u8 = 0x04;
/// Maximum lock duration accepted by `CTAPHID_LOCK` (seconds).
const MAX_LOCK_SECONDS: u8 = 10;

/// Path to the Linux UHID character device.
const UHID_PATH: &str = "/dev/uhid";
/// Total size of `struct uhid_event` (`__attribute__((__packed__))`).
const UHID_EVENT_SIZE: usize = 4380;
/// Maximum data payload size (`UHID_DATA_MAX`) in UHID event structs.
const UHID_DATA_MAX: usize = 4096;
/// Linux input bus ID for USB (`BUS_USB` from `<linux/input.h>`).
const BUS_USB: u16 = 0x03;

/// UHID event type discriminants from `<linux/uhid.h>`.
const UHID_DESTROY: u32 = 1;
const UHID_START: u32 = 2;
const UHID_STOP: u32 = 3;
const UHID_OPEN: u32 = 4;
const UHID_CLOSE: u32 = 5;
const UHID_OUTPUT: u32 = 6;
const UHID_GET_REPORT: u32 = 9;
const UHID_GET_REPORT_REPLY: u32 = 10;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const UHID_SET_REPORT: u32 = 13;
const UHID_SET_REPORT_REPLY: u32 = 14;

/// POSIX `EIO` error code returned for unsupported `GetReport`/`SetReport` events.
const KERNEL_EIO: u16 = 5;

/// 4-byte CTAPHID channel identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ChannelId(u32);

impl ChannelId {
    /// Reserved invalid channel ID (`0x0000_0000`).
    const ZERO: Self = Self(0x0000_0000);
    /// Broadcast channel ID (`0xFFFF_FFFF`) used to allocate new channels.
    const BROADCAST: Self = Self(0xFFFF_FFFF);

    const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }

    const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    const fn is_broadcast(self) -> bool {
        self.0 == Self::BROADCAST.0
    }

    const fn is_reserved(self) -> bool {
        self.0 == Self::ZERO.0
    }
}

/// CTAPHID command identifier (bit 7 set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CtapHidCmd {
    Ping = 0x81,
    Lock = 0x84,
    Init = 0x86,
    Wink = 0x88,
    Cbor = 0x90,
    Cancel = 0x91,
    Error = 0xBF,
}

impl TryFrom<u8> for CtapHidCmd {
    type Error = CtapHidError;

    fn try_from(byte: u8) -> Result<Self, CtapHidError> {
        match byte {
            0x81 => Ok(Self::Ping),
            0x84 => Ok(Self::Lock),
            0x86 => Ok(Self::Init),
            0x88 => Ok(Self::Wink),
            0x90 => Ok(Self::Cbor),
            0x91 => Ok(Self::Cancel),
            0xBF => Ok(Self::Error),
            _ => Err(CtapHidError::InvalidCmd),
        }
    }
}

/// CTAPHID error codes returned in `CTAPHID_ERROR` (`0xBF`) packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CtapHidError {
    InvalidCmd = 0x01,
    InvalidPar = 0x02,
    InvalidLen = 0x03,
    InvalidSeq = 0x04,
    ChannelBusy = 0x06,
    InvalidChannel = 0x0B,
}

/// Raw 64-byte CTAPHID USB HID packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HidPacket([u8; HID_REPORT_SIZE]);

impl HidPacket {
    /// Parse a Linux UHID `OutputEvent::Output` payload into a 64-byte packet.
    ///
    /// When a HID report descriptor has no Report ID item, Linux UHID may
    /// prepend a leading `0x00` report-ID byte (65 bytes total). Both 65-byte
    /// (with leading `0x00`) and raw 64-byte payloads are accepted.
    fn from_uhid_output(data: &[u8]) -> Option<Self> {
        let slice = match data {
            [0x00, rest @ ..] if rest.len() == HID_REPORT_SIZE => rest,
            slice if slice.len() == HID_REPORT_SIZE => slice,
            _ => return None,
        };
        let mut buf = [0u8; HID_REPORT_SIZE];
        buf.copy_from_slice(slice);
        Some(Self(buf))
    }

    const fn as_bytes(&self) -> &[u8; HID_REPORT_SIZE] {
        &self.0
    }

    const fn channel_id(&self) -> ChannelId {
        ChannelId::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    const fn is_init(&self) -> bool {
        self.0[4] & TYPE_INIT != 0
    }

    const fn cmd_byte(&self) -> u8 {
        self.0[4]
    }

    const fn seq(&self) -> u8 {
        self.0[4] & !TYPE_INIT
    }

    fn payload_len(&self) -> usize {
        usize::from(u16::from_be_bytes([self.0[5], self.0[6]]))
    }

    fn init_data(&self) -> &[u8] {
        &self.0[INIT_HEADER_SIZE..]
    }

    fn cont_data(&self) -> &[u8] {
        &self.0[CONT_HEADER_SIZE..]
    }
}

/// In-progress multi-packet CTAPHID message reassembly state.
#[derive(Debug)]
struct PendingMessage {
    cid: ChannelId,
    cmd: CtapHidCmd,
    expected_len: usize,
    next_seq: u8,
    payload: Vec<u8>,
}

/// Pure-Rust CTAPHID protocol state machine backed by a [`SharedFidoApplet`].
struct CtapHidHandler {
    fido: SharedFidoApplet,
    next_cid: u32,
    channels: HashSet<ChannelId>,
    pending: Option<PendingMessage>,
    lock: Option<(ChannelId, Instant)>,
}

impl CtapHidHandler {
    fn new(fido: SharedFidoApplet) -> Self {
        Self {
            fido,
            next_cid: 1,
            channels: HashSet::new(),
            pending: None,
            lock: None,
        }
    }

    /// Process a single incoming 64-byte CTAPHID packet and return zero or
    /// more 64-byte response packets to write back to the host.
    fn handle_packet(&mut self, packet: &HidPacket) -> Vec<HidPacket> {
        let cid = packet.channel_id();

        if cid.is_reserved() {
            return vec![error_packet(cid, CtapHidError::InvalidChannel)];
        }

        // Expire any elapsed CTAPHID_LOCK before evaluating channel ownership.
        if let Some((_, expires)) = self.lock
            && Instant::now() >= expires
        {
            self.lock = None;
        }

        if packet.is_init() {
            self.handle_init_packet(cid, packet)
        } else {
            self.handle_cont_packet(cid, packet)
        }
    }

    fn handle_init_packet(&mut self, cid: ChannelId, packet: &HidPacket) -> Vec<HidPacket> {
        let cmd = CtapHidCmd::try_from(packet.cmd_byte());

        // Validate channel allocation: BROADCAST only permits CTAPHID_INIT;
        // non-broadcast CIDs must have been allocated previously.
        if cid.is_broadcast() {
            if cmd != Ok(CtapHidCmd::Init) {
                return vec![error_packet(cid, CtapHidError::InvalidChannel)];
            }
        } else if !self.channels.contains(&cid) {
            return vec![error_packet(cid, CtapHidError::InvalidChannel)];
        }

        // Enforce active CTAPHID_LOCK (other channels receive CHANNEL_BUSY,
        // except broadcast INIT which allocates a new CID).
        if let Some((lock_cid, _)) = self.lock
            && lock_cid != cid
            && !cid.is_broadcast()
        {
            return vec![error_packet(cid, CtapHidError::ChannelBusy)];
        }

        // Check interaction with an in-progress multi-packet transaction.
        if let Some(pending) = &self.pending {
            if pending.cid == cid {
                match cmd {
                    Ok(CtapHidCmd::Init) => {
                        // INIT on an allocated channel aborts any pending transaction.
                        self.pending = None;
                    }
                    Ok(CtapHidCmd::Cancel) => {
                        self.pending = None;
                        return Vec::new();
                    }
                    _ => {
                        self.pending = None;
                        return vec![error_packet(cid, CtapHidError::InvalidSeq)];
                    }
                }
            } else if !cid.is_broadcast() {
                return vec![error_packet(cid, CtapHidError::ChannelBusy)];
            }
        }

        let cmd = match cmd {
            Ok(cmd) => cmd,
            Err(err) => return vec![error_packet(cid, err)],
        };

        let expected_len = packet.payload_len();
        if expected_len > MAX_PAYLOAD_LEN {
            return vec![error_packet(cid, CtapHidError::InvalidLen)];
        }

        if expected_len <= INIT_DATA_SIZE {
            let payload = &packet.init_data()[..expected_len];
            self.dispatch_command(cid, cmd, payload)
        } else {
            let mut payload = Vec::with_capacity(expected_len);
            payload.extend_from_slice(packet.init_data());
            self.pending = Some(PendingMessage {
                cid,
                cmd,
                expected_len,
                next_seq: 0,
                payload,
            });
            Vec::new()
        }
    }

    fn handle_cont_packet(&mut self, cid: ChannelId, packet: &HidPacket) -> Vec<HidPacket> {
        let Some(pending) = self.pending.as_mut() else {
            if cid.is_broadcast() || !self.channels.contains(&cid) {
                return vec![error_packet(cid, CtapHidError::InvalidChannel)];
            }
            return vec![error_packet(cid, CtapHidError::InvalidSeq)];
        };

        if pending.cid != cid {
            if cid.is_broadcast() || !self.channels.contains(&cid) {
                return vec![error_packet(cid, CtapHidError::InvalidChannel)];
            }
            return vec![error_packet(cid, CtapHidError::ChannelBusy)];
        }

        if packet.seq() != pending.next_seq {
            self.pending = None;
            return vec![error_packet(cid, CtapHidError::InvalidSeq)];
        }

        let remaining = pending.expected_len - pending.payload.len();
        let take = remaining.min(CONT_DATA_SIZE);
        pending.payload.extend_from_slice(&packet.cont_data()[..take]);
        pending.next_seq = pending.next_seq.wrapping_add(1);

        if pending.payload.len() == pending.expected_len {
            let completed = self.pending.take().expect("pending message present");
            self.dispatch_command(completed.cid, completed.cmd, &completed.payload)
        } else {
            Vec::new()
        }
    }

    fn dispatch_command(
        &mut self,
        cid: ChannelId,
        cmd: CtapHidCmd,
        payload: &[u8],
    ) -> Vec<HidPacket> {
        match cmd {
            CtapHidCmd::Init => self.handle_init_cmd(cid, payload),
            CtapHidCmd::Ping => encode_message(cid, CtapHidCmd::Ping, payload),
            CtapHidCmd::Wink => {
                if !payload.is_empty() {
                    return vec![error_packet(cid, CtapHidError::InvalidLen)];
                }
                debug!(cid = format_args!("{:#010x}", cid.0), "CTAPHID_WINK");
                encode_message(cid, CtapHidCmd::Wink, &[])
            }
            CtapHidCmd::Cancel => {
                debug!(cid = format_args!("{:#010x}", cid.0), "CTAPHID_CANCEL");
                Vec::new()
            }
            CtapHidCmd::Lock => self.handle_lock_cmd(cid, payload),
            CtapHidCmd::Cbor => {
                let response = self.fido.handle_ctap2(payload);
                encode_message(cid, CtapHidCmd::Cbor, &response)
            }
            CtapHidCmd::Error => vec![error_packet(cid, CtapHidError::InvalidCmd)],
        }
    }

    fn handle_init_cmd(&mut self, cid: ChannelId, payload: &[u8]) -> Vec<HidPacket> {
        if payload.len() != 8 {
            return vec![error_packet(cid, CtapHidError::InvalidLen)];
        }

        let assigned_cid = if cid.is_broadcast() {
            self.allocate_channel()
        } else {
            cid
        };

        let mut resp = [0u8; 17];
        resp[..8].copy_from_slice(payload);
        resp[8..12].copy_from_slice(&assigned_cid.to_be_bytes());
        resp[12] = CTAPHID_PROTOCOL_VERSION;
        resp[13] = 0; // major device version
        resp[14] = 1; // minor device version
        resp[15] = 0; // build device version
        resp[16] = CAPABILITY_CBOR | CAPABILITY_WINK;

        debug!(
            assigned_cid = format_args!("{:#010x}", assigned_cid.0),
            "CTAPHID_INIT"
        );
        encode_message(cid, CtapHidCmd::Init, &resp)
    }

    fn handle_lock_cmd(&mut self, cid: ChannelId, payload: &[u8]) -> Vec<HidPacket> {
        let [seconds] = *payload else {
            return vec![error_packet(cid, CtapHidError::InvalidLen)];
        };
        if seconds > MAX_LOCK_SECONDS {
            return vec![error_packet(cid, CtapHidError::InvalidPar)];
        }
        if seconds == 0 {
            if self.lock.is_some_and(|(owner, _)| owner == cid) {
                self.lock = None;
            }
        } else {
            self.lock = Some((cid, Instant::now() + Duration::from_secs(u64::from(seconds))));
        }
        encode_message(cid, CtapHidCmd::Lock, &[])
    }

    fn allocate_channel(&mut self) -> ChannelId {
        loop {
            let candidate = ChannelId(self.next_cid);
            self.next_cid = self.next_cid.wrapping_add(1);
            if !candidate.is_reserved()
                && !candidate.is_broadcast()
                && self.channels.insert(candidate)
            {
                return candidate;
            }
        }
    }
}

/// Encode a single `CTAPHID_ERROR` (`0xBF`) response packet.
fn error_packet(cid: ChannelId, error: CtapHidError) -> HidPacket {
    let mut buf = [0u8; HID_REPORT_SIZE];
    buf[..4].copy_from_slice(&cid.to_be_bytes());
    buf[4] = CtapHidCmd::Error as u8;
    buf[5..7].copy_from_slice(&1u16.to_be_bytes());
    buf[7] = error as u8;
    HidPacket(buf)
}

/// Fragment a CTAPHID message into 64-byte initialization and continuation
/// packets.
fn encode_message(cid: ChannelId, cmd: CtapHidCmd, payload: &[u8]) -> Vec<HidPacket> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return vec![error_packet(cid, CtapHidError::InvalidLen)];
    }

    let total_len = u16::try_from(payload.len()).expect("payload <= MAX_PAYLOAD_LEN fits in u16");
    let first_len = payload.len().min(INIT_DATA_SIZE);

    let mut packets = Vec::with_capacity(
        1 + payload.len().saturating_sub(INIT_DATA_SIZE).div_ceil(CONT_DATA_SIZE),
    );

    let mut init = [0u8; HID_REPORT_SIZE];
    init[..4].copy_from_slice(&cid.to_be_bytes());
    init[4] = cmd as u8;
    init[5..7].copy_from_slice(&total_len.to_be_bytes());
    init[INIT_HEADER_SIZE..INIT_HEADER_SIZE + first_len].copy_from_slice(&payload[..first_len]);
    packets.push(HidPacket(init));

    for (seq, chunk) in payload[first_len..].chunks(CONT_DATA_SIZE).enumerate() {
        let mut cont = [0u8; HID_REPORT_SIZE];
        cont[..4].copy_from_slice(&cid.to_be_bytes());
        cont[4] = u8::try_from(seq).expect("payload <= MAX_PAYLOAD_LEN fits in 128 cont packets");
        cont[CONT_HEADER_SIZE..CONT_HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
        packets.push(HidPacket(cont));
    }

    packets
}

/// Kernel-to-userspace event decoded from `/dev/uhid`.
#[derive(Debug, PartialEq, Eq)]
enum UhidEvent {
    Start,
    Stop,
    Open,
    Close,
    Output { data: Vec<u8> },
    GetReport { id: u32 },
    SetReport { id: u32 },
    Unknown(u32),
}

/// Encode a `UHID_CREATE2` (`struct uhid_event`) buffer.
///
/// Layout (`__attribute__((__packed__))`, 4380 bytes total):
/// - `0..4`: `type: u32 = UHID_CREATE2 (11)`
/// - `4..132`: `name: [u8; 128]` (NUL-terminated)
/// - `132..196`: `phys: [u8; 64]`
/// - `196..260`: `uniq: [u8; 64]`
/// - `260..262`: `rd_size: u16`
/// - `262..264`: `bus: u16`
/// - `264..268`: `vendor: u32`
/// - `268..272`: `product: u32`
/// - `272..276`: `version: u32`
/// - `276..280`: `country: u32`
/// - `280..4376`: `rd_data: [u8; 4096]`
fn encode_uhid_create2(
    name: &str,
    bus: u16,
    vendor: u32,
    product: u32,
    rd_data: &[u8],
) -> io::Result<[u8; UHID_EVENT_SIZE]> {
    if rd_data.len() > UHID_DATA_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HID report descriptor exceeds UHID_DATA_MAX",
        ));
    }
    let rd_size = u16::try_from(rd_data.len()).expect("rd_data.len() <= UHID_DATA_MAX fits in u16");

    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());

    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(127);
    buf[4..4 + name_len].copy_from_slice(&name_bytes[..name_len]);

    buf[260..262].copy_from_slice(&rd_size.to_ne_bytes());
    buf[262..264].copy_from_slice(&bus.to_ne_bytes());
    buf[264..268].copy_from_slice(&vendor.to_ne_bytes());
    buf[268..272].copy_from_slice(&product.to_ne_bytes());
    buf[280..280 + rd_data.len()].copy_from_slice(rd_data);
    Ok(buf)
}

/// Encode a `UHID_DESTROY` (`struct uhid_event`) buffer.
fn encode_uhid_destroy() -> [u8; UHID_EVENT_SIZE] {
    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_DESTROY.to_ne_bytes());
    buf
}

/// Encode a `UHID_INPUT2` (`struct uhid_event`) buffer.
///
/// Layout: `0..4` type (12), `4..6` size (`u16`), `6..4102` data (`[u8; 4096]`).
fn encode_uhid_input2(data: &[u8]) -> io::Result<[u8; UHID_EVENT_SIZE]> {
    if data.len() > UHID_DATA_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UHID input report exceeds UHID_DATA_MAX",
        ));
    }
    let size = u16::try_from(data.len()).expect("data.len() <= UHID_DATA_MAX fits in u16");

    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
    buf[4..6].copy_from_slice(&size.to_ne_bytes());
    buf[6..6 + data.len()].copy_from_slice(data);
    Ok(buf)
}

/// Encode a `UHID_GET_REPORT_REPLY` (`struct uhid_event`) buffer.
///
/// Layout: `0..4` type (10), `4..8` id (`u32`), `8..10` err (`u16`),
/// `10..12` size (`u16`), `12..4108` data (`[u8; 4096]`).
fn encode_uhid_get_report_reply(
    id: u32,
    err: u16,
    data: &[u8],
) -> io::Result<[u8; UHID_EVENT_SIZE]> {
    if data.len() > UHID_DATA_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UHID get_report reply exceeds UHID_DATA_MAX",
        ));
    }
    let size = u16::try_from(data.len()).expect("data.len() <= UHID_DATA_MAX fits in u16");

    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_GET_REPORT_REPLY.to_ne_bytes());
    buf[4..8].copy_from_slice(&id.to_ne_bytes());
    buf[8..10].copy_from_slice(&err.to_ne_bytes());
    buf[10..12].copy_from_slice(&size.to_ne_bytes());
    buf[12..12 + data.len()].copy_from_slice(data);
    Ok(buf)
}

/// Encode a `UHID_SET_REPORT_REPLY` (`struct uhid_event`) buffer.
///
/// Layout: `0..4` type (14), `4..8` id (`u32`), `8..10` err (`u16`).
fn encode_uhid_set_report_reply(id: u32, err: u16) -> [u8; UHID_EVENT_SIZE] {
    let mut buf = [0u8; UHID_EVENT_SIZE];
    buf[0..4].copy_from_slice(&UHID_SET_REPORT_REPLY.to_ne_bytes());
    buf[4..8].copy_from_slice(&id.to_ne_bytes());
    buf[8..10].copy_from_slice(&err.to_ne_bytes());
    buf
}

/// Decode a `struct uhid_event` buffer read from `/dev/uhid`.
fn decode_uhid_event(buf: &[u8; UHID_EVENT_SIZE]) -> io::Result<UhidEvent> {
    let event_type = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    match event_type {
        UHID_START => Ok(UhidEvent::Start),
        UHID_STOP => Ok(UhidEvent::Stop),
        UHID_OPEN => Ok(UhidEvent::Open),
        UHID_CLOSE => Ok(UhidEvent::Close),
        UHID_OUTPUT => {
            // `uhid_output_req`: `4..4100` data (`[u8; 4096]`), `4100..4102` size (`u16`),
            // `4102` rtype (`u8`).
            let size = usize::from(u16::from_ne_bytes([buf[4100], buf[4101]]));
            if size > UHID_DATA_MAX {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("UHID_OUTPUT size {size} exceeds UHID_DATA_MAX"),
                ));
            }
            Ok(UhidEvent::Output {
                data: buf[4..4 + size].to_vec(),
            })
        }
        UHID_GET_REPORT => {
            let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
            Ok(UhidEvent::GetReport { id })
        }
        UHID_SET_REPORT => {
            let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
            Ok(UhidEvent::SetReport { id })
        }
        other => Ok(UhidEvent::Unknown(other)),
    }
}

/// Minimal pure-Rust wrapper around a blocking `/dev/uhid` file descriptor.
struct UhidDevice {
    file: File,
}

impl UhidDevice {
    /// Open `/dev/uhid` in blocking mode and register a virtual HID device via `UHID_CREATE2`.
    fn create(
        name: &str,
        bus: u16,
        vendor: u32,
        product: u32,
        rd_data: &[u8],
    ) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(UHID_PATH)?;
        let event = encode_uhid_create2(name, bus, vendor, product, rd_data)?;
        file.write_all(&event)?;
        Ok(Self { file })
    }

    /// Block until the next `uhid_event` arrives from the kernel and decode it.
    fn read_event(&mut self) -> io::Result<UhidEvent> {
        let mut buf = [0u8; UHID_EVENT_SIZE];
        let n = self.file.read(&mut buf)?;
        if n < UHID_EVENT_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("short read from {UHID_PATH}: {n} of {UHID_EVENT_SIZE} bytes"),
            ));
        }
        decode_uhid_event(&buf)
    }

    /// Send an input report to the kernel via `UHID_INPUT2`.
    fn write_input(&mut self, data: &[u8]) -> io::Result<()> {
        let event = encode_uhid_input2(data)?;
        self.file.write_all(&event)
    }

    /// Reply to a `UHID_GET_REPORT` request via `UHID_GET_REPORT_REPLY`.
    fn write_get_report_reply(&mut self, id: u32, err: u16, data: &[u8]) -> io::Result<()> {
        let event = encode_uhid_get_report_reply(id, err, data)?;
        self.file.write_all(&event)
    }

    /// Reply to a `UHID_SET_REPORT` request via `UHID_SET_REPORT_REPLY`.
    fn write_set_report_reply(&mut self, id: u32, err: u16) -> io::Result<()> {
        let event = encode_uhid_set_report_reply(id, err);
        self.file.write_all(&event)
    }
}

impl Drop for UhidDevice {
    fn drop(&mut self) {
        let event = encode_uhid_destroy();
        let _ = self.file.write_all(&event);
    }
}

/// Create and register the virtual FIDO2 HID device via `/dev/uhid`.
fn create_device() -> io::Result<UhidDevice> {
    UhidDevice::create(
        DEVICE_NAME,
        BUS_USB,
        VENDOR_ID,
        PRODUCT_ID,
        &FIDO_HID_REPORT_DESCRIPTOR,
    )
}

/// Run the UHID event loop on an already-created `UhidDevice`.
fn serve_device(device: &mut UhidDevice, fido: SharedFidoApplet) -> io::Result<()> {
    let mut handler = CtapHidHandler::new(fido);

    loop {
        match device.read_event() {
            Ok(UhidEvent::Output { data }) => {
                let Some(packet) = HidPacket::from_uhid_output(&data) else {
                    warn!(len = data.len(), "ignoring malformed UHID output report");
                    continue;
                };
                for response in handler.handle_packet(&packet) {
                    device.write_input(response.as_bytes())?;
                }
            }
            Ok(UhidEvent::Start) => debug!("UHID device started"),
            Ok(UhidEvent::Open) => debug!("UHID device opened by client"),
            Ok(UhidEvent::Close) => debug!("UHID device closed by client"),
            Ok(UhidEvent::Stop) => {
                info!("UHID device stopped by kernel");
                return Ok(());
            }
            Ok(UhidEvent::GetReport { id }) => {
                let _ = device.write_get_report_reply(id, KERNEL_EIO, &[]);
            }
            Ok(UhidEvent::SetReport { id }) => {
                let _ = device.write_set_report_reply(id, KERNEL_EIO);
            }
            Ok(UhidEvent::Unknown(ty)) => {
                debug!(event_type = ty, "ignoring unknown UHID event type");
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Run the Linux UHID (`CTAPHID`) transport in the foreground.
pub fn run(fido: SharedFidoApplet) -> ExitCode {
    let mut device = match create_device() {
        Ok(device) => device,
        Err(e) => {
            error!("cannot open /dev/uhid: {e}");
            return ExitCode::FAILURE;
        }
    };

    info!(
        vendor = format_args!("{VENDOR_ID:#06x}"),
        product = format_args!("{PRODUCT_ID:#06x}"),
        "registered virtual FIDO2 UHID device"
    );

    if let Err(e) = serve_device(&mut device, fido) {
        error!("UHID transport error: {e}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

/// Open `/dev/uhid` and spawn a background thread serving CTAPHID requests
/// against `fido` alongside another transport (such as `pcscd` or `vpcd`).
///
/// Opening `/dev/uhid` happens synchronously before spawning the thread so
/// permission or device errors are reported immediately to the caller.
///
/// # Errors
///
/// Returns an [`io::Error`] if `/dev/uhid` cannot be opened or the background
/// thread cannot be spawned.
pub fn spawn(fido: SharedFidoApplet) -> io::Result<JoinHandle<()>> {
    let mut device = create_device()?;
    info!(
        vendor = format_args!("{VENDOR_ID:#06x}"),
        product = format_args!("{PRODUCT_ID:#06x}"),
        "registered virtual FIDO2 UHID device (background)"
    );

    thread::Builder::new()
        .name("sftcrd-uhid".into())
        .spawn(move || {
            if let Err(e) = serve_device(&mut device, fido) {
                error!("UHID transport error: {e}");
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;

    /// Send a complete CTAPHID message (splitting into init + continuation
    /// packets) and reassemble the response packets into `(cid, cmd, payload)`.
    fn exchange(
        handler: &mut CtapHidHandler,
        cid: ChannelId,
        cmd: CtapHidCmd,
        payload: &[u8],
    ) -> (ChannelId, CtapHidCmd, Vec<u8>) {
        let tx_packets = encode_message(cid, cmd, payload);
        let mut rx_packets = Vec::new();
        for pkt in &tx_packets {
            rx_packets.extend(handler.handle_packet(pkt));
        }
        reassemble(&rx_packets)
    }

    fn reassemble(packets: &[HidPacket]) -> (ChannelId, CtapHidCmd, Vec<u8>) {
        assert!(!packets.is_empty(), "expected at least one response packet");
        let first = &packets[0];
        assert!(first.is_init(), "first response packet must be init");
        let cid = first.channel_id();
        let cmd = CtapHidCmd::try_from(first.cmd_byte()).expect("valid response cmd");
        let expected_len = first.payload_len();

        let mut data = Vec::with_capacity(expected_len);
        let first_take = expected_len.min(INIT_DATA_SIZE);
        data.extend_from_slice(&first.init_data()[..first_take]);

        for (expected_seq, pkt) in packets[1..].iter().enumerate() {
            assert!(!pkt.is_init(), "expected continuation packet");
            assert_eq!(pkt.channel_id(), cid);
            assert_eq!(usize::from(pkt.seq()), expected_seq);
            let remaining = expected_len - data.len();
            let take = remaining.min(CONT_DATA_SIZE);
            data.extend_from_slice(&pkt.cont_data()[..take]);
        }

        assert_eq!(data.len(), expected_len);
        (cid, cmd, data)
    }

    fn allocate_cid(handler: &mut CtapHidHandler) -> ChannelId {
        let nonce = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let (resp_cid, cmd, data) =
            exchange(handler, ChannelId::BROADCAST, CtapHidCmd::Init, &nonce);
        assert_eq!(resp_cid, ChannelId::BROADCAST);
        assert_eq!(cmd, CtapHidCmd::Init);
        assert_eq!(data.len(), 17);
        assert_eq!(&data[..8], &nonce);
        assert_eq!(data[12], CTAPHID_PROTOCOL_VERSION);
        assert_eq!(data[16], CAPABILITY_CBOR | CAPABILITY_WINK);
        ChannelId::from_be_bytes([data[8], data[9], data[10], data[11]])
    }

    fn cbor_encode(value: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).expect("encode CBOR");
        out
    }

    #[test]
    fn uhid_output_strips_optional_leading_report_id() {
        let mut raw = [0u8; 64];
        raw[0..4].copy_from_slice(&ChannelId::BROADCAST.to_be_bytes());
        raw[4] = CtapHidCmd::Init as u8;

        // 64-byte payload accepted directly.
        assert_eq!(
            HidPacket::from_uhid_output(&raw).expect("64-byte packet"),
            HidPacket(raw)
        );

        // 65-byte payload with leading 0x00 report-ID byte stripped.
        let mut with_report_id = vec![0x00];
        with_report_id.extend_from_slice(&raw);
        assert_eq!(
            HidPacket::from_uhid_output(&with_report_id).expect("65-byte packet"),
            HidPacket(raw)
        );

        // Non-zero leading byte on 65-byte payload or wrong length rejected.
        with_report_id[0] = 0x01;
        assert!(HidPacket::from_uhid_output(&with_report_id).is_none());
        assert!(HidPacket::from_uhid_output(&[0u8; 10]).is_none());
    }

    #[test]
    fn ctaphid_init_and_ping_round_trip() {
        let mut handler = CtapHidHandler::new(SharedFidoApplet::default());
        let cid1 = allocate_cid(&mut handler);
        let cid2 = allocate_cid(&mut handler);
        assert_ne!(cid1, ChannelId::ZERO);
        assert_ne!(cid1, ChannelId::BROADCAST);
        assert_ne!(cid1, cid2);

        // Multi-packet PING (> 57 bytes) echoes back identically.
        let payload: Vec<u8> = (0u8..150).collect();
        let (resp_cid, cmd, echoed) = exchange(&mut handler, cid1, CtapHidCmd::Ping, &payload);
        assert_eq!(resp_cid, cid1);
        assert_eq!(cmd, CtapHidCmd::Ping);
        assert_eq!(echoed, payload);
    }

    #[test]
    fn ctaphid_cbor_get_info_make_credential_and_get_assertion() {
        let shared = SharedFidoApplet::default();
        let mut handler = CtapHidHandler::new(shared);
        let cid = allocate_cid(&mut handler);

        // 1. authenticatorGetInfo (0x04) — multi-packet CBOR response.
        let (resp_cid, cmd, info_resp) = exchange(&mut handler, cid, CtapHidCmd::Cbor, &[0x04]);
        assert_eq!(resp_cid, cid);
        assert_eq!(cmd, CtapHidCmd::Cbor);
        assert_eq!(info_resp[0], 0x00, "GetInfo must return CTAP2_OK");
        assert!(
            info_resp.len() > INIT_DATA_SIZE,
            "GetInfo response should exercise multi-packet fragmentation"
        );

        // 2. authenticatorMakeCredential (0x01) — multi-packet CBOR request & response.
        let make_cred_map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Bytes(vec![0xAA; 32])), // clientDataHash
            (
                Value::Integer(2.into()),
                Value::Map(vec![
                    (Value::Text("id".into()), Value::Text("example.com".into())),
                    (
                        Value::Text("name".into()),
                        Value::Text("Example Corp".into()),
                    ),
                ]),
            ), // rp
            (
                Value::Integer(3.into()),
                Value::Map(vec![
                    (Value::Text("id".into()), Value::Bytes(b"user-1".to_vec())),
                    (
                        Value::Text("name".into()),
                        Value::Text("alice@example.com".into()),
                    ),
                ]),
            ), // user
            (
                Value::Integer(4.into()),
                Value::Array(vec![Value::Map(vec![
                    (Value::Text("alg".into()), Value::Integer((-7).into())),
                    (
                        Value::Text("type".into()),
                        Value::Text("public-key".into()),
                    ),
                ])]),
            ), // pubKeyCredParams (ES256)
            (
                Value::Integer(7.into()),
                Value::Map(vec![(Value::Text("rk".into()), Value::Bool(true))]),
            ), // options: discoverable credential
        ]);
        let mut mc_req = vec![0x01];
        mc_req.extend_from_slice(&cbor_encode(&make_cred_map));
        assert!(
            mc_req.len() > INIT_DATA_SIZE,
            "MakeCredential request should exercise multi-packet reassembly"
        );

        let (_, cmd, mc_resp) = exchange(&mut handler, cid, CtapHidCmd::Cbor, &mc_req);
        assert_eq!(cmd, CtapHidCmd::Cbor);
        assert_eq!(mc_resp[0], 0x00, "MakeCredential must return CTAP2_OK");

        // 3. authenticatorGetAssertion (0x02) for the discoverable credential.
        let get_assert_map = Value::Map(vec![
            (
                Value::Integer(1.into()),
                Value::Text("example.com".into()),
            ), // rpId
            (Value::Integer(2.into()), Value::Bytes(vec![0xBB; 32])), // clientDataHash
        ]);
        let mut ga_req = vec![0x02];
        ga_req.extend_from_slice(&cbor_encode(&get_assert_map));

        let (_, cmd, ga_resp) = exchange(&mut handler, cid, CtapHidCmd::Cbor, &ga_req);
        assert_eq!(cmd, CtapHidCmd::Cbor);
        assert_eq!(ga_resp[0], 0x00, "GetAssertion must return CTAP2_OK");
    }

    #[test]
    fn ctaphid_invalid_channel_and_invalid_seq_errors() {
        let mut handler = CtapHidHandler::new(SharedFidoApplet::default());

        // Non-INIT command on BROADCAST -> ERR_INVALID_CHANNEL.
        let (cid, cmd, err) = exchange(&mut handler, ChannelId::BROADCAST, CtapHidCmd::Ping, b"hi");
        assert_eq!(cid, ChannelId::BROADCAST);
        assert_eq!(cmd, CtapHidCmd::Error);
        assert_eq!(err, [CtapHidError::InvalidChannel as u8]);

        // Any command on reserved CID 0 -> ERR_INVALID_CHANNEL.
        let (cid, cmd, err) = exchange(&mut handler, ChannelId::ZERO, CtapHidCmd::Init, &[0; 8]);
        assert_eq!(cid, ChannelId::ZERO);
        assert_eq!(cmd, CtapHidCmd::Error);
        assert_eq!(err, [CtapHidError::InvalidChannel as u8]);

        // Unallocated CID -> ERR_INVALID_CHANNEL.
        let unknown = ChannelId(0xDEAD_BEEF);
        let (cid, cmd, err) = exchange(&mut handler, unknown, CtapHidCmd::Ping, b"hi");
        assert_eq!(cid, unknown);
        assert_eq!(cmd, CtapHidCmd::Error);
        assert_eq!(err, [CtapHidError::InvalidChannel as u8]);

        // Wrong continuation sequence number -> ERR_INVALID_SEQ.
        let valid_cid = allocate_cid(&mut handler);
        let packets = encode_message(valid_cid, CtapHidCmd::Ping, &[0x42; 120]);
        assert!(packets.len() >= 3);
        assert_eq!(handler.handle_packet(&packets[0]), Vec::new());
        // Skip seq 0 and send seq 1 instead.
        let resp = handler.handle_packet(&packets[2]);
        let (cid, cmd, err) = reassemble(&resp);
        assert_eq!(cid, valid_cid);
        assert_eq!(cmd, CtapHidCmd::Error);
        assert_eq!(err, [CtapHidError::InvalidSeq as u8]);
    }

    #[test]
    fn uhid_event_wire_layout_create2_input2_and_output() {
        // UHID_CREATE2: 4380-byte packed struct uhid_event.
        let create = encode_uhid_create2(
            DEVICE_NAME,
            BUS_USB,
            VENDOR_ID,
            PRODUCT_ID,
            &FIDO_HID_REPORT_DESCRIPTOR,
        )
        .expect("encode UHID_CREATE2");
        assert_eq!(create.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(create[0..4].try_into().unwrap()),
            UHID_CREATE2
        );
        assert_eq!(
            &create[4..4 + DEVICE_NAME.len()],
            DEVICE_NAME.as_bytes()
        );
        assert_eq!(create[4 + DEVICE_NAME.len()], 0);
        assert_eq!(
            u16::from_ne_bytes(create[260..262].try_into().unwrap()),
            u16::try_from(FIDO_HID_REPORT_DESCRIPTOR.len()).unwrap()
        );
        assert_eq!(
            u16::from_ne_bytes(create[262..264].try_into().unwrap()),
            BUS_USB
        );
        assert_eq!(
            u32::from_ne_bytes(create[264..268].try_into().unwrap()),
            VENDOR_ID
        );
        assert_eq!(
            u32::from_ne_bytes(create[268..272].try_into().unwrap()),
            PRODUCT_ID
        );
        assert_eq!(
            &create[280..280 + FIDO_HID_REPORT_DESCRIPTOR.len()],
            &FIDO_HID_REPORT_DESCRIPTOR
        );

        // UHID_INPUT2: type at 0..4, size at 4..6, data at 6..6+len.
        let report = [0xA5u8; HID_REPORT_SIZE];
        let input = encode_uhid_input2(&report).expect("encode UHID_INPUT2");
        assert_eq!(input.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(input[0..4].try_into().unwrap()),
            UHID_INPUT2
        );
        assert_eq!(
            u16::from_ne_bytes(input[4..6].try_into().unwrap()),
            u16::try_from(HID_REPORT_SIZE).unwrap()
        );
        assert_eq!(&input[6..6 + HID_REPORT_SIZE], &report);

        // UHID_OUTPUT: type at 0..4, data at 4..4100, size at 4100..4102, rtype at 4102.
        let mut raw_output = [0u8; UHID_EVENT_SIZE];
        raw_output[0..4].copy_from_slice(&UHID_OUTPUT.to_ne_bytes());
        raw_output[4..4 + HID_REPORT_SIZE].copy_from_slice(&report);
        raw_output[4100..4102]
            .copy_from_slice(&u16::try_from(HID_REPORT_SIZE).unwrap().to_ne_bytes());
        raw_output[4102] = 1; // UHID_OUTPUT_REPORT
        assert_eq!(
            decode_uhid_event(&raw_output).expect("decode UHID_OUTPUT"),
            UhidEvent::Output {
                data: report.to_vec()
            }
        );

        // Oversized UHID_OUTPUT length is rejected cleanly instead of panicking.
        raw_output[4100..4102].copy_from_slice(&4097u16.to_ne_bytes());
        assert_eq!(
            decode_uhid_event(&raw_output).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // UHID_DESTROY encodes discriminant 1 at 0..4.
        let destroy = encode_uhid_destroy();
        assert_eq!(destroy.len(), UHID_EVENT_SIZE);
        assert_eq!(
            u32::from_ne_bytes(destroy[0..4].try_into().unwrap()),
            UHID_DESTROY
        );
    }
}
