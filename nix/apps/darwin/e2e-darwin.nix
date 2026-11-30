{ pkgs, ... }:
{
  runtimeInputs = [ pkgs.jq ];
  text = ''
    piv_info=$(keyroostctl piv info --json)
    jq -e '.serial == 12345 or .serial == "12345"' <<<"$piv_info" >/dev/null
    echo "OK: keyroostctl piv info -> serial=12345"

    pgp_info=$(keyroostctl openpgp info --json)
    jq -e '.serial == "00003039" and .key_present_sig == true' <<<"$pgp_info" >/dev/null
    echo "OK: keyroostctl openpgp info -> serial=00003039"

    piv_status=$(yubico-piv-tool -r sftcrd -a status)
    grep -q "12345" <<<"$piv_status"
    echo "OK: yubico-piv-tool -r sftcrd -a status -> 12345"
  '';
}
