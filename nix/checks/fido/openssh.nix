{
  nodes.host.services.sftcrd = {
    uhid.enable = true;
    config = {
      fido = {
        pin = "123456";
      };
    };
  };

  testScript = ''
    wait_for_uhid_device()

    # Non-interactive askpass helper that supplies the FIDO2 PIN when prompted by ssh-keygen
    write_tmp("/tmp/fido-askpass.sh", "#!/bin/sh\necho 123456\n")
    host.succeed("chmod +x /tmp/fido-askpass.sh")

    ssh_env = "SSH_ASKPASS=/tmp/fido-askpass.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0"
    write_tmp("/tmp/payload.txt", "hello sftcrd fido2 openssh\n")

    def ssh_sign_and_verify(key_path, pubkey, identity):
        signers = f"/tmp/allowed_signers_{identity.split('@')[0]}"
        write_tmp(signers, f"{identity} {pubkey}\n")
        host.succeed(f"{ssh_env} ssh-keygen -Y sign -f {shlex.quote(key_path)} -n file /tmp/payload.txt")
        host.succeed(
            f"ssh-keygen -Y verify -f {shlex.quote(signers)} -I {shlex.quote(identity)} -n file -s /tmp/payload.txt.sig < /tmp/payload.txt"
        )
        host.succeed("rm -f /tmp/payload.txt.sig")

    # 1. Generate non-resident ed25519-sk and ecdsa-sk keys
    host.succeed(f'{ssh_env} ssh-keygen -t ed25519-sk -N "" -C "ed25519-sk-test" -f /tmp/id_ed25519_sk')
    host.succeed(f'{ssh_env} ssh-keygen -t ecdsa-sk -N "" -C "ecdsa-sk-test" -f /tmp/id_ecdsa_sk')

    ed_pub = host.succeed("cat /tmp/id_ed25519_sk.pub").strip()
    ec_pub = host.succeed("cat /tmp/id_ecdsa_sk.pub").strip()
    assert ed_pub.startswith("sk-ssh-ed25519@openssh.com "), f"Unexpected ed25519-sk pubkey: {ed_pub}"
    assert ec_pub.startswith("sk-ecdsa-sha2-nistp256@openssh.com "), f"Unexpected ecdsa-sk pubkey: {ec_pub}"

    # 2. Sign and verify a payload with both non-resident keys using ssh-keygen -Y
    ssh_sign_and_verify("/tmp/id_ed25519_sk", ed_pub, "alice@example.com")
    ssh_sign_and_verify("/tmp/id_ecdsa_sk", ec_pub, "bob@example.com")

    # 3. Generate resident (-O resident) ed25519-sk and ecdsa-sk keys
    host.succeed(
        f'{ssh_env} ssh-keygen -t ed25519-sk -O resident -O user=res-ed -N "" -f /tmp/id_ed25519_sk_res'
    )
    host.succeed(
        f'{ssh_env} ssh-keygen -t ecdsa-sk -O resident -O user=res-ec -N "" -f /tmp/id_ecdsa_sk_res'
    )

    ed_res_pub = " ".join(host.succeed("cat /tmp/id_ed25519_sk_res.pub").strip().split()[:2])
    ec_res_pub = " ".join(host.succeed("cat /tmp/id_ecdsa_sk_res.pub").strip().split()[:2])

    # 4. Download resident keys from the token with ssh-keygen -K
    host.succeed("mkdir -p /tmp/downloaded")
    host.succeed(f'cd /tmp/downloaded && {ssh_env} ssh-keygen -K -N ""')

    downloaded_pubs = [
        " ".join(host.succeed(f"cat {shlex.quote(pub_file)}").strip().split()[:2])
        for pub_file in host.succeed("ls /tmp/downloaded/*.pub").splitlines()
    ]

    assert ed_res_pub in downloaded_pubs, (
        f"Resident ed25519-sk key not found in downloaded keys:\n{downloaded_pubs}"
    )
    assert ec_res_pub in downloaded_pubs, (
        f"Resident ecdsa-sk key not found in downloaded keys:\n{downloaded_pubs}"
    )

    # 5. Sign and verify with a downloaded resident key
    downloaded_ed_key = host.succeed("ls /tmp/downloaded/id_ed25519_sk_rk* | grep -v '\\.pub$' | head -n1").strip()
    ssh_sign_and_verify(downloaded_ed_key, ed_res_pub, "res@example.com")
  '';
}
