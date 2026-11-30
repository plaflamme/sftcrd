#!/usr/bin/env python3
"""Live smoke test for the activated nix-darwin sftcrd service and IFD bundle."""

import ctypes
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

PLIST_PATH = Path("/Library/LaunchDaemons/org.nixos.sftcrd.plist")
SOCKET_PATH = Path("/var/run/sftcrd/sftcrd.sock")
BUNDLE_PATH = Path("/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle")
INFO_PLIST_PATH = BUNDLE_PATH / "Contents" / "Info.plist"
DYLIB_PATH = BUNDLE_PATH / "Contents" / "MacOS" / "libsftcrd_ifd.dylib"

# macOS PC/SC-Lite IFD Handler v3 ABI types (32-bit DWORD and RESPONSECODE)
DWORD = ctypes.c_uint32
RESPONSECODE = ctypes.c_int32
UCHAR_P = ctypes.POINTER(ctypes.c_uint8)
DWORD_P = ctypes.POINTER(DWORD)

IFD_SUCCESS = 0
IFD_ICC_PRESENT = 615
IFD_POWER_UP = 500
SCARD_PROTOCOL_T1 = 0x0002
MAX_ATR_SIZE = 33


class SCardIoHeader(ctypes.Structure):
    _fields_ = [
        ("protocol", DWORD),
        ("length", DWORD),
    ]


def check_launchd() -> None:
    assert PLIST_PATH.exists(), f"Missing launchd plist: {PLIST_PATH}"
    res = subprocess.run(
        ["sudo", "launchctl", "list", "org.nixos.sftcrd"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, (
        f"launchctl list org.nixos.sftcrd failed ({res.returncode}):\n"
        f"stdout: {res.stdout}\nstderr: {res.stderr}"
    )
    print(f"OK: {PLIST_PATH} exists and org.nixos.sftcrd is loaded")


def wait_for_socket(timeout_secs: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        try:
            st = os.stat(SOCKET_PATH)
            if stat.S_ISSOCK(st.st_mode):
                print(f"OK: socket ready at {SOCKET_PATH}")
                return
        except FileNotFoundError:
            pass
        time.sleep(0.2)
    raise AssertionError(f"Timed out waiting for socket {SOCKET_PATH}")


def check_bundle_plist() -> None:
    assert INFO_PLIST_PATH.exists(), f"Missing Info.plist: {INFO_PLIST_PATH}"
    res = subprocess.run(
        ["plutil", "-lint", str(INFO_PLIST_PATH)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, (
        f"plutil -lint failed ({res.returncode}):\n"
        f"stdout: {res.stdout}\nstderr: {res.stderr}"
    )
    print(f"OK: {INFO_PLIST_PATH} passed plutil -lint")


def check_ifd_dylib() -> None:
    assert DYLIB_PATH.exists(), f"Missing IFD dylib: {DYLIB_PATH}"
    lib = ctypes.CDLL(str(DYLIB_PATH))

    lib.IFDHCreateChannelByName.argtypes = [DWORD, ctypes.c_char_p]
    lib.IFDHCreateChannelByName.restype = RESPONSECODE

    lib.IFDHICCPresence.argtypes = [DWORD]
    lib.IFDHICCPresence.restype = RESPONSECODE

    lib.IFDHPowerICC.argtypes = [DWORD, DWORD, UCHAR_P, DWORD_P]
    lib.IFDHPowerICC.restype = RESPONSECODE

    lib.IFDHTransmitToICC.argtypes = [
        DWORD,
        SCardIoHeader,
        UCHAR_P,
        DWORD,
        UCHAR_P,
        DWORD_P,
        ctypes.POINTER(SCardIoHeader),
    ]
    lib.IFDHTransmitToICC.restype = RESPONSECODE

    lib.IFDHCloseChannel.argtypes = [DWORD]
    lib.IFDHCloseChannel.restype = RESPONSECODE

    lun = DWORD(0)

    # Pass a macOS usb: device name to verify fallback to /var/run/sftcrd/sftcrd.sock
    rc = lib.IFDHCreateChannelByName(lun, b"usb:05ac/8242:test")
    assert rc == IFD_SUCCESS, f"IFDHCreateChannelByName failed: {rc}"

    try:
        rc = lib.IFDHICCPresence(lun)
        assert rc == IFD_ICC_PRESENT, f"IFDHICCPresence returned {rc}, expected {IFD_ICC_PRESENT}"

        atr_buf = (ctypes.c_uint8 * MAX_ATR_SIZE)()
        atr_len = DWORD(MAX_ATR_SIZE)
        rc = lib.IFDHPowerICC(lun, DWORD(IFD_POWER_UP), atr_buf, ctypes.byref(atr_len))
        assert rc == IFD_SUCCESS, f"IFDHPowerICC failed: {rc}"
        atr = bytes(atr_buf[: atr_len.value])
        assert len(atr) > 0, "IFDHPowerICC returned empty ATR"
        print(f"OK: powered up card, ATR={atr.hex()}")

        def transmit(apdu: bytes) -> bytes:
            tx_buf = (ctypes.c_uint8 * len(apdu))(*apdu)
            rx_buf = (ctypes.c_uint8 * 258)()
            rx_len = DWORD(len(rx_buf))
            send_pci = SCardIoHeader(protocol=SCARD_PROTOCOL_T1, length=0)
            recv_pci = SCardIoHeader()
            code = lib.IFDHTransmitToICC(
                lun,
                send_pci,
                tx_buf,
                DWORD(len(apdu)),
                rx_buf,
                ctypes.byref(rx_len),
                ctypes.byref(recv_pci),
            )
            assert code == IFD_SUCCESS, f"IFDHTransmitToICC failed: {code}"
            return bytes(rx_buf[: rx_len.value])

        # PIV SELECT: 00 A4 04 00 05 A0 00 00 03 08
        piv_select = bytes.fromhex("00 A4 04 00 05 A0 00 00 03 08")
        resp = transmit(piv_select)
        assert resp.endswith(b"\x90\x00"), f"PIV SELECT failed: {resp.hex()}"
        print(f"OK: PIV SELECT -> {resp.hex()}")

        # Yubico GET SERIAL: 00 F8 00 00 00 (Le=0) -> expected 12345 (0x00003039) + 90 00
        get_serial = bytes.fromhex("00 F8 00 00 00")
        resp = transmit(get_serial)
        expected = bytes.fromhex("00 00 30 39 90 00")
        assert resp == expected, f"GET SERIAL returned {resp.hex()}, expected {expected.hex()}"
        print(f"OK: GET SERIAL -> {resp.hex()} (12345)")
    finally:
        rc = lib.IFDHCloseChannel(lun)
        assert rc == IFD_SUCCESS, f"IFDHCloseChannel failed: {rc}"
        print("OK: IFDHCloseChannel succeeded")


def check_pcsc_tools(timeout_secs: float = 15.0) -> None:
    sw_bin = Path("/run/current-system/sw/bin")
    keyroostctl = str(sw_bin / "keyroostctl")
    yubico_piv_tool = str(sw_bin / "yubico-piv-tool")

    deadline = time.monotonic() + timeout_secs
    last_err = ""
    while time.monotonic() < deadline:
        res = subprocess.run(
            [keyroostctl, "piv", "info", "--json"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            piv_info = json.loads(res.stdout)
            assert str(piv_info.get("serial")) == "12345", (
                f"Expected serial 12345 in keyroostctl piv info, got: {piv_info}"
            )
            print(f"OK: keyroostctl piv info -> serial={piv_info.get('serial')}")
            break
        last_err = f"rc={res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
        time.sleep(0.5)
    else:
        sp = subprocess.run(
            ["system_profiler", "SPSmartCardsDataType"],
            capture_output=True,
            text=True,
        )
        raise AssertionError(
            f"Timed out waiting for SmartCardServices reader:\n{last_err}\n"
            f"SPSmartCardsDataType:\n{sp.stdout}"
        )

    res = subprocess.run(
        [keyroostctl, "openpgp", "info", "--json"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, (
        f"keyroostctl openpgp info failed ({res.returncode}):\n"
        f"stdout: {res.stdout}\nstderr: {res.stderr}"
    )
    assert "Test<<User" in res.stdout, f"Expected Test<<User in openpgp info:\n{res.stdout}"
    print("OK: keyroostctl openpgp info -> Test<<User")

    res = subprocess.run(
        [yubico_piv_tool, "-r", "sftcrd", "-a", "status"],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, (
        f"yubico-piv-tool status failed ({res.returncode}):\n"
        f"stdout: {res.stdout}\nstderr: {res.stderr}"
    )
    assert "12345" in res.stdout, f"Expected serial 12345 in yubico-piv-tool status:\n{res.stdout}"
    print("OK: yubico-piv-tool -r sftcrd -a status -> 12345")


def main() -> int:
    try:
        check_launchd()
        wait_for_socket()
        check_bundle_plist()
        check_ifd_dylib()
        check_pcsc_tools()
    except Exception:
        log_path = Path("/var/log/sftcrd.log")
        if log_path.exists():
            print("--- /var/log/sftcrd.log ---", file=sys.stderr)
            print(log_path.read_text(errors="replace"), file=sys.stderr)
        raise
    print("ALL DARWIN SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
