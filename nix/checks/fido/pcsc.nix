{
  nodes.host =
    { lib, pkgs, ... }:
    let
      hasPcsc = builtins.any (f: lib.hasPrefix "-DUSE_PCSC=" f) (pkgs.libfido2.cmakeFlags or [ ]);
      libfido2Pcsc =
        if hasPcsc then
          pkgs.libfido2
        else
          pkgs.libfido2.overrideAttrs (old: {
            cmakeFlags = (old.cmakeFlags or [ ]) ++ [ "-DUSE_PCSC=ON" ];
            buildInputs = (old.buildInputs or [ ]) ++ [ pkgs.pcsclite ];
          });
    in
    {
      services.sftcrd.uhid.enable = false;
      environment.systemPackages = [ libfido2Pcsc ];
    };

  testScript = ''
    dev = wait_for_pcsc_device()
    all_tokens = host.succeed("fido2-token -L")
    assert "vendor=0x1209, product=0x5f7c" not in all_tokens, (
        f"Unexpected UHID device when uhid.enable = false:\n{all_tokens}"
    )

    # 1. fido2-token -I over ISO 7816-4 APDUs
    assert_fido_info(dev, "53465443524446328000000000000001")

    # 2. fido2-cred -M / -V & fido2-assert -G / -V (ES256) over PC/SC APDU
    es256_cred_id, es256_pub = fido_make_cred(
        dev, "pcsc_es256", "es256", "pcsc.example", "pcscuser", b"pcsc-user-es256", b"pcsc-es256-cred"
    )
    fido_get_assert(
        dev,
        "pcsc_es256",
        "pcsc.example",
        b"pcsc-es256-assert",
        cred_id=es256_cred_id,
        pub_path=es256_pub,
        alg="es256",
    )

    # 3. fido2-cred -M / -V & fido2-assert -G / -V (EdDSA) over PC/SC APDU
    ed_cred_id, ed_pub = fido_make_cred(
        dev, "pcsc_eddsa", "eddsa", "pcsc-ed.example", "pcsced", b"pcsc-user-eddsa", b"pcsc-eddsa-cred"
    )
    fido_get_assert(
        dev,
        "pcsc_eddsa",
        "pcsc-ed.example",
        b"pcsc-eddsa-assert",
        cred_id=ed_cred_id,
        pub_path=ed_pub,
        alg="eddsa",
    )
  '';
}
