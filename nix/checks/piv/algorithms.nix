{ pkgs, ... }: {
  testScript = ''
    def rsa_mechanisms(bits = [256, 384, 512]):
      return [f"SHA{str(bits)}-RSA-PKCS{style}" for bits in bits for style in ["", "-PSS"]]

    # Test all supported key algorithms in slot 9A
    algorithms = [
        ("eccp256", False, ["ECDSA-SHA256"]),
        ("eccp384", False, ["ECDSA-SHA384"]),
        ("eccp521", True, []),
        ("rsa1024", False, rsa_mechanisms([256])),
        ("rsa2048", False, rsa_mechanisms()),
        ("rsa3072", False, rsa_mechanisms()),
        ("rsa4096", False, rsa_mechanisms()),
    ]

    slot="9a"
    for alg, force, mechanisms in algorithms:
        tmp_dir = host.succeed(f"mktemp -d tmp.{alg}.XXXXXX").strip()

        force_flag = " --force" if force else ""
        keyroostctl(f"piv key generate --slot {slot} --algorithm {alg} --mgmt-key env:MGMT{force_flag} --yes")
        keyroostctl(f"piv cert generate --slot {slot} --subject 'CN=Test-{alg}-{slot}' --mgmt-key env:MGMT --pin env:PIN --yes")
        keyroostctl(f"piv test --slot {slot} --pin env:PIN")
        keyroostctl(f"piv cert export --slot {slot} --out {tmp_dir}/cert.pem --overwrite")
        keyroostctl(f"piv cert import --slot {slot} --in {tmp_dir}/cert.pem --mgmt-key env:MGMT --yes")
        keyroostctl(f"piv cert export --slot {slot} --out {tmp_dir}/cert_2.pem --overwrite")
        host.succeed(f"cmp {tmp_dir}/cert.pem {tmp_dir}/cert_2.pem")

        def pkcs11_tool(args):
          return host.succeed(f"${pkgs.opensc}/bin/pkcs11-tool --module ${pkgs.opensc}/lib/opensc-pkcs11.so {args}")

        for mech in mechanisms:
          msg_file = f"{tmp_dir}/msg_{mech}.txt"
          sig_file = f"{tmp_dir}/sig_{mech}.bin"

          host.succeed(f"echo 'data to sign' > {msg_file}")
          pkcs11_tool(f"--pin 123456 --sign --id 01 --mechanism {mech} -i {msg_file} -o {sig_file}")
          pkcs11_tool(f"--pin 123456 --verify --id 01 --mechanism {mech} -i {msg_file} --signature-file {sig_file}")
  '';
}
