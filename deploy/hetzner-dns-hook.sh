#!/usr/bin/env bash
# certbot manual hook for DNS-01 via Hetzner Cloud DNS API.
# Usage: certbot --manual --manual-auth-hook "hook.sh auth" --manual-cleanup-hook "hook.sh cleanup"
# Reads HETZNER_TOKEN from /etc/letsencrypt/hetzner-dns.env (root-only).
set -euo pipefail
. /etc/letsencrypt/hetzner-dns.env
API=https://api.hetzner.cloud/v1
# DNS zone: set ZONE in the env file, else the last two labels of the certificate domain
ZONE="${ZONE:-$(printf %s "$CERTBOT_DOMAIN" | awk -F. '{print $(NF-1)"."$NF}')}"
# CERTBOT_DOMAIN is e.g. bridgex.example.org (wildcard arrives without "*.")
name="_acme-challenge.${CERTBOT_DOMAIN%.$ZONE}"
auth=(-H "Authorization: Bearer ${HETZNER_TOKEN}" -H "Content-Type: application/json")
case "${1:-}" in
  auth)
    value="\"${CERTBOT_VALIDATION}\""
    code=$(curl -s -o /tmp/hz.out -w '%{http_code}' "${auth[@]}" -X POST "$API/zones/$ZONE/rrsets" \
      -d "{\"name\":\"$name\",\"type\":\"TXT\",\"ttl\":60,\"records\":[{\"value\":$(printf '%s' "$value" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')}]}")
    if [ "$code" != 201 ]; then
      # rrset exists (second challenge for the same name): append the record
      code=$(curl -s -o /tmp/hz.out -w '%{http_code}' "${auth[@]}" -X POST "$API/zones/$ZONE/rrsets/$name/TXT/actions/add_records" \
        -d "{\"records\":[{\"value\":$(printf '%s' "$value" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')}]}")
      [ "$code" = 201 ] || { echo "hetzner dns add failed: $code $(head -c 300 /tmp/hz.out)" >&2; exit 1; }
    fi
    sleep 45 ;;
  cleanup)
    curl -s -o /dev/null "${auth[@]}" -X DELETE "$API/zones/$ZONE/rrsets/$name/TXT" || true ;;
  *) echo "usage: $0 auth|cleanup" >&2; exit 2 ;;
esac
