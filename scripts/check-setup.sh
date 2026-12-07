#!/usr/bin/env bash
# ok/bad only print, so `A && ok || bad` is safe here.
# shellcheck disable=SC2015
# Verify a bridgex deployment from the outside: DNS, certificate, ports, edge.
#   scripts/check-setup.sh tunnel.example.com [server-ip]
# Needs: dig, openssl, curl, nc. Exit code 0 only if every check passes.
set -u
DOMAIN="${1:?usage: check-setup.sh <domain> [expected-ip]}"
WANT_IP="${2:-}"
CONTROL_PORT="${CONTROL_PORT:-4321}"
pass=0; fail=0; warn=0
ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n        fix: %s\n' "$1" "$2"; fail=$((fail+1)); }
wrn()  { printf '  \033[33mWARN\033[0m  %s\n        note: %s\n' "$1" "$2"; warn=$((warn+1)); }
for t in dig openssl curl nc; do command -v "$t" >/dev/null || { echo "missing tool: $t"; exit 2; }; done

echo "DNS for $DOMAIN"
apex_ip="$(dig +short A "$DOMAIN" | grep -E '^[0-9.]+$' | head -1)"
rand="chk-$RANDOM"
wild_ip="$(dig +short A "$rand.$DOMAIN" | grep -E '^[0-9.]+$' | head -1)"
if [ -n "$apex_ip" ]; then ok "A $DOMAIN -> $apex_ip"; else bad "no A record for $DOMAIN" "add: $DOMAIN  A  <server ip>"; fi
if [ -n "$wild_ip" ]; then ok "A *.$DOMAIN -> $wild_ip (probe $rand)"; else bad "no wildcard record for *.$DOMAIN" "add: *.$DOMAIN  A  <server ip>"; fi
if [ -n "$apex_ip" ] && [ -n "$wild_ip" ]; then
  [ "$apex_ip" = "$wild_ip" ] && ok "apex and wildcard point to the same IP" || bad "apex ($apex_ip) and wildcard ($wild_ip) differ" "point both records at the bridgex server"
fi
[ -n "$WANT_IP" ] && { [ "$apex_ip" = "$WANT_IP" ] && ok "matches expected IP $WANT_IP" || bad "expected $WANT_IP but DNS says ${apex_ip:-none}" "update the A records"; }
if dig +short AAAA "$DOMAIN" | grep -q ':'; then wrn "AAAA record present" "make sure the server listens on IPv6 too, or remove the AAAA record"; fi

echo "Control port $CONTROL_PORT (TLS)"
if nc -z -w5 "$DOMAIN" "$CONTROL_PORT" 2>/dev/null; then ok "TCP $DOMAIN:$CONTROL_PORT reachable"; else bad "$DOMAIN:$CONTROL_PORT unreachable" "open the port in the firewall / cloud firewall and check 'systemctl status bridgex'"; fi
cert="$(echo | openssl s_client -connect "$DOMAIN:$CONTROL_PORT" -servername "$DOMAIN" 2>/dev/null | openssl x509 2>/dev/null)"
if [ -z "$cert" ]; then
  bad "no TLS certificate on the control port" "set tls_cert/tls_key in server.toml (plaintext control exposes tokens)"
else
  sans="$(echo "$cert" | openssl x509 -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/.*DNS:\(.*\)/\1/p' | tr -d ' ')"
  echo "$sans" | grep -qx "$DOMAIN" && ok "certificate covers $DOMAIN" || bad "certificate does not cover $DOMAIN (SANs: ${sans//$'\n'/ })" "issue a cert for $DOMAIN and *.$DOMAIN"
  echo "$sans" | grep -qx "\*.$DOMAIN" && ok "certificate covers *.$DOMAIN" || bad "certificate does not cover *.$DOMAIN" "wildcard certs need the DNS-01 challenge"
  end="$(echo "$cert" | openssl x509 -noout -enddate | cut -d= -f2)"
  if echo "$cert" | openssl x509 -noout -checkend $((14*86400)) >/dev/null; then ok "certificate valid until $end"; else bad "certificate expires within 14 days ($end)" "check certbot renewal and the deploy hook"; fi
fi

echo "Edge (HTTP/HTTPS)"
code="$(curl -s -o /dev/null -m10 -w '%{http_code}' "https://$rand.$DOMAIN/" 2>/dev/null)"
case "$code" in 404) ok "https://$rand.$DOMAIN/ -> 404 (bridgex answers, unknown tunnel)";; 200|301|302|403) wrn "https://$rand.$DOMAIN/ -> $code" "an unknown tunnel should return 404; another site may be catching the wildcard";; 000) bad "HTTPS to https://$rand.$DOMAIN/ failed (TLS or connect)" "check the nginx server block and certificate paths";; *) wrn "https://$rand.$DOMAIN/ -> $code" "expected 404 from bridgex";; esac
rc="$(curl -s -o /dev/null -m10 -w '%{http_code} %{redirect_url}' "http://$rand.$DOMAIN/" 2>/dev/null)"
case "$rc" in 301*|308*) ok "plain HTTP redirects to HTTPS";; *) wrn "plain HTTP -> $rc" "add a port-80 redirect to HTTPS in nginx";; esac

echo
printf 'result: %d passed, %d warnings, %d failed\n' "$pass" "$warn" "$fail"
[ "$fail" -eq 0 ]
