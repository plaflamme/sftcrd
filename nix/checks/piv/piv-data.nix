{ pkgs, ... }:
let
  pivApdu = pkgs.writers.writePython3Bin "piv-apdu"
    {
      libraries = [ pkgs.python3Packages.pyscard ];
      doCheck = false;
    }
    ''
      import sys
      from smartcard.System import readers

      PIV_AID = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]


      def connect_piv():
          rlist = readers()
          assert rlist, "No PC/SC readers found"
          reader = next((r for r in rlist if "sftcrd" in str(r).lower()), rlist[0])
          conn = reader.createConnection()
          conn.connect()
          _, sw1, sw2 = transmit(conn, [0x00, 0xA4, 0x04, 0x00, len(PIV_AID)] + PIV_AID)
          assert (sw1, sw2) == (0x90, 0x00), f"SELECT PIV failed: {sw1:02X}{sw2:02X}"
          return conn


      def transmit(conn, apdu):
          data, sw1, sw2 = conn.transmit(apdu)
          buf = list(data)
          while sw1 == 0x61:
              more, sw1, sw2 = conn.transmit([0x00, 0xC0, 0x00, 0x00, sw2])
              buf.extend(more)
          return bytes(buf), sw1, sw2


      def verify_pin(conn, pin=b"123456"):
          padded = list(pin) + [0xFF] * (8 - len(pin))
          _, sw1, sw2 = transmit(conn, [0x00, 0x20, 0x00, 0x80, 0x08] + padded)
          return (sw1 << 8) | sw2


      def get_data(conn, tag):
          t = [(tag >> 16) & 0xFF, (tag >> 8) & 0xFF, tag & 0xFF]
          data, sw1, sw2 = transmit(
              conn, [0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03] + t + [0x00]
          )
          return data, (sw1 << 8) | sw2


      def unwrap_53(raw):
          assert len(raw) >= 2 and raw[0] == 0x53, f"Expected tag 0x53, got {raw.hex()}"
          if raw[1] < 0x80:
              length = raw[1]
              offset = 2
          elif raw[1] == 0x81:
              length = raw[2]
              offset = 3
          elif raw[1] == 0x82:
              length = (raw[2] << 8) | raw[3]
              offset = 4
          else:
              raise AssertionError(f"Unsupported length encoding: {raw[:4].hex()}")
          assert offset + length == len(raw), (
              f"Length mismatch: {len(raw)} vs {offset + length}"
          )
          return raw[offset:]


      def ga_sign_9c(conn, digest=b"\x2b" * 32):
          assert len(digest) == 32
          template = [0x7C, 0x24, 0x82, 0x00, 0x81, 0x20] + list(digest)
          apdu = [0x00, 0x87, 0x11, 0x9C, len(template)] + template + [0x00]
          return transmit(conn, apdu)


      def main():
          cmd = sys.argv[1]
          if cmd == "get_expect_sw":
              tag = int(sys.argv[2], 16)
              expected_sw = int(sys.argv[3], 16)
              need_pin = len(sys.argv) > 4 and sys.argv[4] == "pin"
              conn = connect_piv()
              if need_pin:
                  sw = verify_pin(conn)
                  assert sw == 0x9000, f"VERIFY failed: {sw:04X}"
              data, sw = get_data(conn, tag)
              assert sw == expected_sw, (
                  f"GET DATA {tag:06X}: expected {expected_sw:04X}, got {sw:04X}"
              )
              if sw == 0x9000:
                  sys.stdout.write(unwrap_53(data).hex())
          elif cmd == "test_always_ordering":
              expected_hex = sys.argv[2]
              conn = connect_piv()

              # Sequence 1: VERIFY -> GA(9C) -> GET DATA(0x5FC121) succeeds
              sw = verify_pin(conn)
              assert sw == 0x9000, f"Seq1 VERIFY failed: {sw:04X}"
              _, sw1, sw2 = ga_sign_9c(conn)
              assert (sw1, sw2) == (0x90, 0x00), f"Seq1 GA(9C) failed: {sw1:02X}{sw2:02X}"
              data, sw = get_data(conn, 0x5FC121)
              assert sw == 0x9000, f"Seq1 GET DATA(0x5FC121) failed: {sw:04X}"
              assert unwrap_53(data).hex() == expected_hex, "Seq1 payload mismatch"

              # Sequence 2: VERIFY -> GET DATA(0x5FC121) -> GA(9C) fails GA with 6982
              sw = verify_pin(conn)
              assert sw == 0x9000, f"Seq2 VERIFY failed: {sw:04X}"
              data, sw = get_data(conn, 0x5FC121)
              assert sw == 0x9000, f"Seq2 GET DATA(0x5FC121) failed: {sw:04X}"
              assert unwrap_53(data).hex() == expected_hex, "Seq2 payload mismatch"
              _, sw1, sw2 = ga_sign_9c(conn)
              assert (sw1, sw2) == (0x69, 0x82), (
                  f"Seq2 GA(9C) expected 6982, got {sw1:02X}{sw2:02X}"
              )
          else:
              raise SystemExit(f"Unknown command: {cmd}")


      if __name__ == "__main__":
          main()
    '';
in
{
  testScript = ''
    piv_apdu = "${pkgs.lib.getExe pivApdu}"
    mgmt = "010203040506070801020304050607080102030405060708"

    # 1. Application data objects (0x5FA100..=0x5FA1FF)
    # Unwritten slot-associated and unassociated objects fail with 6A82 (not found).
    for tag in ["5FA19A", "5FA19D", "5FA182", "5FA100"]:
        host.succeed(f"{piv_apdu} get_expect_sw {tag} 6A82")
        host.fail(f"yubico-piv-tool -r sftcrd -a read-object --id=0x{tag}")

    # Write piv-data-shaped payloads ("c2sp.org/piv-data" + entry bytes) with management key.
    piv_data_9a = (b"c2sp.org/piv-data" + b"\x01\x02\x03\x04\x05\x06").hex()
    piv_data_00 = (b"c2sp.org/piv-data" + b"\xAA\xBB\xCC\xDD").hex()

    host.succeed(f"printf '{piv_data_9a}' | yubico-piv-tool -r sftcrd -a write-object --id=0x5FA19A -f hex -k{mgmt}")
    host.succeed(f"printf '{piv_data_00}' | yubico-piv-tool -r sftcrd -a write-object --id=0x5FA100 -f hex -k{mgmt}")

    # Reading 0x5FA1xx back without PIN verification returns byte-identical data.
    read_9a = host.succeed("yubico-piv-tool -r sftcrd -a read-object --id=0x5FA19A -f hex").strip()
    assert read_9a == piv_data_9a, f"0x5FA19A mismatch: {read_9a} != {piv_data_9a}"
    read_00 = host.succeed("yubico-piv-tool -r sftcrd -a read-object --id=0x5FA100 -f hex").strip()
    assert read_00 == piv_data_00, f"0x5FA100 mismatch: {read_00} != {piv_data_00}"
    assert host.succeed(f"{piv_apdu} get_expect_sw 5FA19A 9000").strip() == piv_data_9a
    assert host.succeed(f"{piv_apdu} get_expect_sw 5FA100 9000").strip() == piv_data_00

    # 2. Cardholder Iris Images (0x5FC121) and Printed Information (0x5FC109) PIN-gating
    sealing_key = "e122c120" + ("ab" * 32)
    printed_info = "0108" + "5465737455736572"  # tag 01 len 8 "TestUser"

    # Unwritten read without PIN fails with 6982.
    host.succeed(f"{piv_apdu} get_expect_sw 5FC121 6982")
    host.succeed(f"{piv_apdu} get_expect_sw 5FC109 6982")

    # Write with management key succeeds.
    host.succeed(f"printf '{sealing_key}' | yubico-piv-tool -r sftcrd -a write-object --id=0x5FC121 -f hex -k{mgmt}")
    host.succeed(f"printf '{printed_info}' | yubico-piv-tool -r sftcrd -a write-object --id=0x5FC109 -f hex -k{mgmt}")

    # Reading without PIN still fails with 6982.
    host.succeed(f"{piv_apdu} get_expect_sw 5FC121 6982")
    host.fail("yubico-piv-tool -r sftcrd -a read-object --id=0x5FC121 -f hex")
    host.succeed(f"{piv_apdu} get_expect_sw 5FC109 6982")
    host.fail("yubico-piv-tool -r sftcrd -a read-object --id=0x5FC109 -f hex")

    # Reading after verifying PIN succeeds and returns exact payload byte-for-byte.
    read_iris = host.succeed("yubico-piv-tool -r sftcrd -a verify-pin -P 123456 -a read-object --id=0x5FC121 -f hex").strip()
    assert read_iris == sealing_key, f"0x5FC121 mismatch: {read_iris} != {sealing_key}"
    read_printed = host.succeed("yubico-piv-tool -r sftcrd -a verify-pin -P 123456 -a read-object --id=0x5FC109 -f hex").strip()
    assert read_printed == printed_info, f"0x5FC109 mismatch: {read_printed} != {printed_info}"
    assert host.succeed(f"{piv_apdu} get_expect_sw 5FC121 9000 pin").strip() == sealing_key
    assert host.succeed(f"{piv_apdu} get_expect_sw 5FC109 9000 pin").strip() == printed_info

    # 3. PIN-policy 'always' ordering (slot 9C)
    keyroostctl("piv key generate --slot 9c --mgmt-key env:MGMT --yes")
    host.succeed(f"{piv_apdu} test_always_ordering {sealing_key}")

    # 4. PIV RESET (0xFB)
    keyroostctl("piv reset --yes")

    # Application data objects return not-found (6A82) without PIN.
    host.succeed(f"{piv_apdu} get_expect_sw 5FA19A 6A82")
    host.succeed(f"{piv_apdu} get_expect_sw 5FA100 6A82")

    # After re-verifying factory PIN, 0x5FC121 and 0x5FC109 also return not-found (6A82).
    host.succeed(f"{piv_apdu} get_expect_sw 5FC121 6A82 pin")
    host.succeed(f"{piv_apdu} get_expect_sw 5FC109 6A82 pin")
  '';
}
