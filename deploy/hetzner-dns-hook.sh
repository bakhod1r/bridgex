#!/usr/bin/env bash
# certbot manual hook for DNS-01 via Hetzner Cloud DNS API.
# Usage: certbot --manual --manual-auth-hook "hook.sh auth" --manual-cleanup-hook "hook.sh cleanup"
# Reads HETZNER_TOKEN from /etc/letsencrypt/hetzner-dns.env (root-only).
set -euo pipefail
umask 077
# shellcheck disable=SC1091
. /etc/letsencrypt/hetzner-dns.env
: "${HETZNER_TOKEN:?HETZNER_TOKEN missing}"
API=https://api.hetzner.cloud/v1
: "${CERTBOT_DOMAIN:?CERTBOT_DOMAIN missing}"
# DNS zone: set ZONE in the env file, else the last two labels of the certificate domain
ZONE="${ZONE:-$(printf %s "$CERTBOT_DOMAIN" | awk -F. '{print $(NF-1)"."$NF}')}"
# Strict hostname validation before anything lands in a URL
re='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
[[ "$CERTBOT_DOMAIN" =~ $re ]] || { echo "invalid CERTBOT_DOMAIN" >&2; exit 2; }
[[ "$ZONE" =~ $re ]] || { echo "invalid ZONE" >&2; exit 2; }
[[ "$CERTBOT_DOMAIN" == "$ZONE" || "$CERTBOT_DOMAIN" == *".$ZONE" ]] || { echo "CERTBOT_DOMAIN not inside ZONE" >&2; exit 2; }
if [ "$CERTBOT_DOMAIN" = "$ZONE" ]; then name="_acme-challenge"; else name="_acme-challenge.${CERTBOT_DOMAIN%."$ZONE"}"; fi

out=$(mktemp)
trap 'rm -f "$out"' EXIT

# Token goes to curl via a config on stdin, never on the command line (visible in ps).
api() { # method path [json-body]; prints HTTP code
  local cfg
  cfg=$(printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$HETZNER_TOKEN")
  if [ -n "${3:-}" ]; then
    printf '%s\n' "$cfg" | curl -s -o "$out" -w '%{http_code}' -K - -X "$1" "$API$2" --data-binary "$3"
  else
    printf '%s\n' "$cfg" | curl -s -o "$out" -w '%{http_code}' -K - -X "$1" "$API$2"
  fi
}

case "${1:-}" in
  auth)
    : "${CERTBOT_VALIDATION:?CERTBOT_VALIDATION missing}"
    [[ "$CERTBOT_VALIDATION" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "invalid CERTBOT_VALIDATION" >&2; exit 2; }
    value="\"\\\"${CERTBOT_VALIDATION}\\\"\""
    code=$(api POST "/zones/$ZONE/rrsets" \
      "{\"name\":\"$name\",\"type\":\"TXT\",\"ttl\":60,\"records\":[{\"value\":$value}]}")
    if [ "$code" != 201 ]; then
      # rrset exists (second challenge for the same name): append the record
      code=$(api POST "/zones/$ZONE/rrsets/$name/TXT/actions/add_records" "{\"records\":[{\"value\":$value}]}")
      [ "$code" = 201 ] || { echo "hetzner dns add failed: $code $(head -c 300 "$out")" >&2; exit 1; }
    fi
    sleep 45 ;;
  cleanup)
    api DELETE "/zones/$ZONE/rrsets/$name/TXT" >/dev/null || true ;;
  *) echo "usage: $0 auth|cleanup" >&2; exit 2 ;;
esac
