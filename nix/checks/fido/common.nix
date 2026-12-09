{ lib, ... }:
{
  testScript = lib.mkOrder 600 ''
    import base64
    import hashlib
    import re
    import shlex
    import time

    UHID_DEVICE_RE = re.compile(r"^(/dev/hidraw\d+):\s+vendor=0x1209,\s+product=0x5f7c")

    def wait_for_fido_device(matcher, description, attempts=30, interval=0.5):
        for _ in range(attempts):
            out = host.succeed("fido2-token -L")
            for line in out.splitlines():
                dev = matcher(line.strip())
                if dev:
                    return dev
            time.sleep(interval)
        tokens = host.succeed("fido2-token -L")
        raise AssertionError(f"{description} not found in fido2-token -L:\n{tokens}")

    def wait_for_uhid_device():
        return wait_for_fido_device(
            lambda line: (m := UHID_DEVICE_RE.match(line)) and m.group(1),
            "Virtual UHID device",
        )

    def wait_for_pcsc_device():
        return wait_for_fido_device(
            lambda line: line.split(": ", 1)[0] if line.startswith("pcsc://") else None,
            "pcsc:// FIDO2 reader",
        )

    # Run a libfido2 CLI command, optionally feeding stdin lines with no controlling tty
    # so libfido2's readpassphrase falls back to stdin instead of blocking on /dev/tty.
    def run_fido(cmd, stdin_text=None):
        if stdin_text is None:
            return host.succeed(cmd)
        inner = f"printf %s {shlex.quote(stdin_text)} | {cmd}"
        return host.succeed(f"setsid -w sh -c {shlex.quote(inner)}")

    def b64(data):
        return base64.b64encode(data).decode()

    def b64_sha256(data):
        return b64(hashlib.sha256(data).digest())

    def write_tmp(path, content):
        host.succeed(f"printf %s {shlex.quote(content)} > {shlex.quote(path)}")

    def assert_fido_info(dev, aaguid):
        info = host.succeed(f"fido2-token -I {shlex.quote(dev)}")
        for version in ("FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1"):
            assert version in info, f"Missing {version} in info:\n{info}"
        assert aaguid.lower() in info.replace("-", "").lower(), (
            f"Missing AAGUID {aaguid} in info:\n{info}"
        )
        return info

    def fido_make_cred(
        dev,
        name,
        alg,
        rp_id,
        user_name,
        user_id,
        challenge,
        pin=None,
        resident=False,
        hmac_secret=False,
    ):
        in_path = f"/tmp/{name}_cred_in"
        out_path = f"/tmp/{name}_cred_out"
        verified_path = f"/tmp/{name}_verified"
        pub_path = f"/tmp/{name}_pub.pem"

        write_tmp(in_path, f"{b64_sha256(challenge)}\n{rp_id}\n{user_name}\n{b64(user_id)}\n")

        m_flags = (" -r" if resident else "") + (" -h" if hmac_secret else "")
        v_flags = " -h" if hmac_secret else ""

        run_fido(
            f"fido2-cred -M{m_flags} -i {shlex.quote(in_path)} -o {shlex.quote(out_path)} {shlex.quote(dev)} {shlex.quote(alg)}",
            f"{pin}\n" if pin is not None else None,
        )
        host.succeed(
            f"fido2-cred -V{v_flags} -i {shlex.quote(out_path)} -o {shlex.quote(verified_path)} {shlex.quote(alg)}"
        )
        lines = host.succeed(f"cat {shlex.quote(verified_path)}").splitlines()
        cred_id = lines[0]
        write_tmp(pub_path, "\n".join(lines[1:]) + "\n")
        return cred_id, pub_path

    def fido_get_assert(
        dev,
        name,
        rp_id,
        challenge,
        cred_id=None,
        pin=None,
        resident=False,
        hmac_salt=None,
        require_pin=False,
        pub_path=None,
        alg=None,
    ):
        in_path = f"/tmp/{name}_assert_in"
        out_path = f"/tmp/{name}_assert_out"

        input_lines = [b64_sha256(challenge), rp_id]
        if cred_id is not None:
            input_lines.append(cred_id)
        if hmac_salt is not None:
            input_lines.append(b64_sha256(hmac_salt))
        write_tmp(in_path, "\n".join(input_lines) + "\n")

        g_flags = (
            (" -r" if resident else "")
            + (" -h" if hmac_salt is not None else "")
            + (" -t pin=true" if require_pin else "")
        )
        run_fido(
            f"fido2-assert -G{g_flags} -i {shlex.quote(in_path)} -o {shlex.quote(out_path)} {shlex.quote(dev)}",
            f"{pin}\n" if pin is not None else None,
        )
        if pub_path is not None:
            assert alg is not None, "alg is required when pub_path is provided"
            v_flags = " -h" if hmac_salt is not None else ""
            host.succeed(
                f"fido2-assert -V{v_flags} -i {shlex.quote(out_path)} {shlex.quote(pub_path)} {shlex.quote(alg)}"
            )
        return host.succeed(f"cat {shlex.quote(out_path)}").splitlines()
  '';
}
