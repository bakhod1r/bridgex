# v0.1.3 release checklist (delete this file after the release)

## 1. Clean up (you, no automation touches `rm`)
```
rm docs/assets/screenshots/_*.png
rm "../console-overview-dark.png" "../console-overview.png" "../console-stats.png" "../console-users.png" "../shot-users.png" "../pages-live.png"
```

## 2. Commit, push, tag
```
git add -A
git commit -m "release: v0.1.3 admin console (login, roles, API, SPA, stats, backup), security fixes"
git push origin main
# wait for CI green on main, then:
git tag v0.1.3 && git push origin v0.1.3
```
Release workflow builds 5 platforms, attests, publishes, runs `bridgex-deploy 0.1.3` on the server.
`homebrew` job is skipped until the `TAP_TOKEN` secret exists (repo Settings > Secrets > Actions).

## 3. Enable the console on the server (after the deploy is healthy)
Backup first: `systemctl list-units | grep bridgex` then `sudo -u bridgex /usr/local/sbin/bridgex-backup` (needs [state]).

Install the new helper scripts once (from a checkout on the server or scp):
```
install -m 755 deploy/bridgex-backup deploy/bridgex-rollback /usr/local/sbin/
install -m 644 deploy/systemd/bridgex-backup.service deploy/systemd/bridgex-backup.timer /etc/systemd/system/
install -m 644 deploy/systemd/bridgex.service /etc/systemd/system/bridgex.service   # new hardening + StateDirectory
systemctl daemon-reload
```

Super admin password hash (0600, owned by the service user):
```
printf '%s' 'CHOOSE-A-LONG-TEMP-PASSWORD' | /opt/bridgex/bin/bridgex-server hash-password | install -m 600 -o bridgex -g bridgex /dev/stdin /opt/bridgex/super_admin.phc
head -c 48 /dev/urandom | install -m 600 -o bridgex -g bridgex /dev/stdin /opt/bridgex/audit.key
```

Add to /opt/bridgex/server.toml (console host must be a separate registrable domain; a subdomain of the
tunnel domain is refused):
```
[state]
dir = "/var/lib/bridgex"
audit_key_file = "/opt/bridgex/audit.key"
[admin]
enabled = true
host = "CONSOLE-DOMAIN"          # e.g. a second domain pointing at the same VPS, with its own cert
local_login = true
super_admin_password_hash_file = "/opt/bridgex/super_admin.phc"
```
Then `systemctl restart bridgex && curl -s localhost:9090/healthz`, add the nginx server block for the
console host from the README ("Admin console" > nginx; SSE needs `proxy_buffering off` and a long
`proxy_read_timeout`), reload nginx, open https://CONSOLE-DOMAIN/admin/, sign in as `super`, change the password.
Then `systemctl enable --now bridgex-backup.timer`.

## 4. Rollback if anything is off
`/usr/local/sbin/bridgex-rollback 0.1.2` (restores the previous binary; if the schema already migrated,
restore a pre-deploy backup first, see README runbook).
