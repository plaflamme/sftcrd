#!/usr/bin/env python3
"""Live smoke test for the activated nix-darwin sftcrd service and SmartCardServices."""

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


def check_pcsc_tools(timeout_secs: float = 15.0) -> None:
    # Test if /etc/reader.conf triggers com.apple.ifdreader on macOS
    reader_conf = (
        'FRIENDLYNAME "sftcrd"\n'
        f'DEVICENAME   {SOCKET_PATH}\n'
        f'LIBPATH      {BUNDLE_PATH}\n'
        "CHANNELID    1\n"
    )
    subprocess.run(
        ["sudo", "tee", "/etc/reader.conf"],
        input=reader_conf,
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        ["sudo", "launchctl", "kickstart", "-k", "system/com.apple.ifdreader"],
        check=False,
    )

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
        ctk_log = subprocess.run(
            [
                "sudo",
                "log",
                "show",
                "--info",
                "--debug",
                "--predicate",
                'process == "com.apple.ifdreader" OR process == "com.apple.usbsmartcardreaderd"',
                "--last",
                "2m",
            ],
            capture_output=True,
            text=True,
        )
        plists_out = subprocess.run(
            [
                "bash",
                "-c",
                "for p in /System/Library/LaunchDaemons/com.apple.ifdreader.plist /System/Library/LaunchDaemons/com.apple.usbsmartcardreaderd.plist; do echo === $p ===; plutil -p \"$p\" 2>&1 || true; done; echo === ifd-ccid Info.plist ===; head -n 45 /usr/libexec/SmartCardServices/drivers/ifd-ccid.bundle/Contents/Info.plist 2>&1 || true",
            ],
            capture_output=True,
            text=True,
        )
        raise AssertionError(
            f"Timed out waiting for SmartCardServices reader:\n{last_err}\n"
            f"SPSmartCardsDataType:\n{sp.stdout}\n"
            f"plists:\n{plists_out.stdout}\n"
            f"ifdreader logs:\n{ctk_log.stdout[-6000:]}\n{ctk_log.stderr}"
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
    pgp_info = json.loads(res.stdout)
    assert pgp_info.get("serial") == "00003039", (
        f"Expected serial 00003039 in openpgp info:\n{res.stdout}"
    )
    assert pgp_info.get("key_present_sig") is True, (
        f"Expected key_present_sig=true in openpgp info:\n{res.stdout}"
    )
    print(f"OK: keyroostctl openpgp info -> serial={pgp_info.get('serial')}, sig_algo={pgp_info.get('sig_algo')}")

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
