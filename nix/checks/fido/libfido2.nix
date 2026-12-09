{
  nodes.host.services.sftcrd = {
    uhid.enable = true;
    config = {
      fido = {
        pin = "123456";
        min_pin_length = 4;
        aaguid = "0102030405060708090a0b0c0d0e0f10";
        credentials = [
          {
            rp_id = "preprov.example";
            rp_name = "Preprovisioned Corp";
            user_id = "preprov-user";
            user_name = "alice@preprov.example";
            user_display_name = "Alice";
            key = "ed25519";
          }
        ];
      };
    };
  };

  testScript = ''
    dev = wait_for_uhid_device()

    # 1. Inspect authenticator info (CTAP 2.1, custom AAGUID, pre-provisioned PIN)
    info = assert_fido_info(dev, "0102030405060708090a0b0c0d0e0f10")
    assert "rk," in info or "rk\n" in info, f"Missing rk option in info:\n{info}"
    assert "credMgmt" in info, f"Missing credMgmt option in info:\n{info}"
    assert "hmac-secret" in info, f"Missing hmac-secret extension in info:\n{info}"
    assert "clientPin" in info and "noclientPin" not in info, (
        f"Expected clientPin to be set from [fido] config:\n{info}"
    )

    # 2. Verify pre-provisioned [fido] resident credential & PIN
    rps_out = run_fido(f"fido2-token -L -r {shlex.quote(dev)}", "123456\n")
    assert "preprov.example" in rps_out, f"Pre-provisioned RP not listed:\n{rps_out}"

    creds_out = run_fido(
        f"fido2-token -L -k preprov.example {shlex.quote(dev)}",
        "123456\n",
    )
    assert "Alice" in creds_out and "eddsa" in creds_out, (
        f"Pre-provisioned credential not listed:\n{creds_out}"
    )

    # Assert against the pre-provisioned resident credential
    preprov_lines = fido_get_assert(
        dev,
        "preprov",
        "preprov.example",
        b"preprov-challenge",
        pin="123456",
        resident=True,
        require_pin=True,
    )
    assert len(preprov_lines) >= 4, (
        f"Unexpected pre-provisioned assertion output:\n{preprov_lines}"
    )

    # 3. Factory reset (fido2-token -R) clears PIN and pre-provisioned credentials
    host.succeed(f"fido2-token -R {shlex.quote(dev)}")
    info_after_reset = host.succeed(f"fido2-token -I {shlex.quote(dev)}")
    assert "noclientPin" in info_after_reset, (
        f"Expected noclientPin after reset:\n{info_after_reset}"
    )

    # 4. Set PIN (fido2-token -S) and change PIN (fido2-token -C)
    run_fido(f"fido2-token -S {shlex.quote(dev)}", "654321\n654321\n")
    info_after_set = host.succeed(f"fido2-token -I {shlex.quote(dev)}")
    assert "clientPin" in info_after_set and "noclientPin" not in info_after_set, (
        f"Expected clientPin after -S:\n{info_after_set}"
    )

    run_fido(f"fido2-token -C {shlex.quote(dev)}", "654321\n246810\n246810\n")
    PIN = "246810"

    # 5. fido2-cred -M / -V & fido2-assert -G / -V: ES256 non-resident
    es256_cred_id, es256_pub = fido_make_cred(
        dev, "es256", "es256", "es256.example", "es256user", b"user-es256", b"es256-cred", pin=PIN
    )
    fido_get_assert(
        dev,
        "es256",
        "es256.example",
        b"es256-assert",
        cred_id=es256_cred_id,
        pin=PIN,
        pub_path=es256_pub,
        alg="es256",
    )

    # 6. fido2-cred -M / -V & fido2-assert -G / -V: EdDSA resident (-r)
    eddsa_cred_id, eddsa_pub = fido_make_cred(
        dev,
        "eddsa",
        "eddsa",
        "eddsa.example",
        "eddsauser",
        b"user-eddsa",
        b"eddsa-cred",
        pin=PIN,
        resident=True,
    )
    fido_get_assert(
        dev,
        "eddsa",
        "eddsa.example",
        b"eddsa-assert",
        pin=PIN,
        resident=True,
        require_pin=True,
        pub_path=eddsa_pub,
        alg="eddsa",
    )

    # 7. fido2-cred -M / -V & fido2-assert -G / -V: resident ES256 with hmac-secret (-h)
    hmac_cred_id, hmac_pub = fido_make_cred(
        dev,
        "hmac",
        "es256",
        "hmac.example",
        "hmacuser",
        b"user-hmac",
        b"hmac-cred",
        pin=PIN,
        resident=True,
        hmac_secret=True,
    )
    out1_lines = fido_get_assert(
        dev,
        "hmac_1",
        "hmac.example",
        b"hmac-assert-1",
        cred_id=hmac_cred_id,
        pin=PIN,
        hmac_salt=b"deterministic-hmac-salt",
        require_pin=True,
        pub_path=hmac_pub,
        alg="es256",
    )
    hmac_secret_1 = base64.b64decode(out1_lines[-1])
    assert len(hmac_secret_1) == 32, f"Expected 32-byte hmac-secret, got {len(hmac_secret_1)}"

    # Second assertion with the same salt must yield the exact same hmac-secret
    out2_lines = fido_get_assert(
        dev,
        "hmac_2",
        "hmac.example",
        b"hmac-assert-1",
        cred_id=hmac_cred_id,
        pin=PIN,
        hmac_salt=b"deterministic-hmac-salt",
        require_pin=True,
        pub_path=hmac_pub,
        alg="es256",
    )
    hmac_secret_2 = base64.b64decode(out2_lines[-1])
    assert hmac_secret_1 == hmac_secret_2, "hmac-secret output was not deterministic for identical salt"

    # 8. CTAP 2.1 CredentialManagement: list RPs, list credentials, delete credential
    rps_list = run_fido(f"fido2-token -L -r {shlex.quote(dev)}", f"{PIN}\n")
    assert "eddsa.example" in rps_list, f"Missing eddsa.example in RP list:\n{rps_list}"
    assert "hmac.example" in rps_list, f"Missing hmac.example in RP list:\n{rps_list}"

    eddsa_creds = run_fido(
        f"fido2-token -L -k eddsa.example {shlex.quote(dev)}",
        f"{PIN}\n",
    )
    assert eddsa_cred_id in eddsa_creds and b64(b"user-eddsa") in eddsa_creds and "eddsa" in eddsa_creds, (
        f"Missing expected eddsa credential in credential list:\n{eddsa_creds}"
    )

    # Delete the eddsa.example resident credential
    run_fido(
        f"fido2-token -D -i {shlex.quote(eddsa_cred_id)} {shlex.quote(dev)}",
        f"{PIN}\n",
    )

    rps_after_delete = run_fido(f"fido2-token -L -r {shlex.quote(dev)}", f"{PIN}\n")
    assert "eddsa.example" not in rps_after_delete, (
        f"Deleted RP still present in RP list:\n{rps_after_delete}"
    )
    assert "hmac.example" in rps_after_delete, (
        f"Remaining RP missing after delete:\n{rps_after_delete}"
    )
  '';
}
