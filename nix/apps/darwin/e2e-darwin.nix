{ pkgs, ... }:
{
  runtimeInputs = [ pkgs.jq ];
  text = ''
    plist="/Library/LaunchDaemons/org.nixos.sftcrd.plist"
    sock="/var/run/sftcrd/sftcrd.sock"
    bundle="/usr/local/libexec/SmartCardServices/drivers/ifd-sftcrd.bundle"
    info_plist="$bundle/Contents/Info.plist"

    test -f "$plist"
    sudo launchctl list org.nixos.sftcrd >/dev/null
    echo "OK: $plist exists and org.nixos.sftcrd is loaded"

    for _ in $(seq 1 50); do
      if [ -S "$sock" ]; then
        break
      fi
      sleep 0.2
    done
    test -S "$sock"
    echo "OK: socket ready at $sock"

    test -f "$info_plist"
    plutil -lint "$info_plist"
    echo "OK: $info_plist passed plutil -lint"

    sudo tee /etc/reader.conf >/dev/null <<EOF
    FRIENDLYNAME "sftcrd"
    DEVICENAME   $sock
    LIBPATH      $bundle
    CHANNELID    1
    EOF
    sudo launchctl kickstart -k system/com.apple.ifdreader || true

    sw_bin="/run/current-system/sw/bin"
    piv_info=""
    for _ in $(seq 1 30); do
      if piv_info=$("$sw_bin/keyroostctl" piv info --json 2>/dev/null); then
        break
      fi
      sleep 0.5
    done
    if [ -z "$piv_info" ]; then
      echo "Timed out waiting for SmartCardServices reader" >&2
      system_profiler SPSmartCardsDataType >&2 || true
      exit 1
    fi
    serial=$(jq -r '.serial' <<<"$piv_info")
    test "$serial" = "12345"
    echo "OK: keyroostctl piv info -> serial=$serial"

    pgp_info=$("$sw_bin/keyroostctl" openpgp info --json)
    jq -e '.serial == "00003039" and .key_present_sig == true' <<<"$pgp_info" >/dev/null
    echo "OK: keyroostctl openpgp info -> serial=00003039"

    piv_status=$("$sw_bin/yubico-piv-tool" -r sftcrd -a status)
    grep -q "12345" <<<"$piv_status"
    echo "OK: yubico-piv-tool -r sftcrd -a status -> 12345"

    echo "ALL DARWIN SMOKE TESTS PASSED"
  '';
}
