# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting:
**Security → Report a vulnerability** on https://github.com/bakhod1r/bridgex/security/advisories/new

Include the version, a description, and steps to reproduce. You will get a reply within a few days.

## Scope notes

- Tokens, the control channel and tunnel data are TLS-encrypted by default; plaintext mode is for loopback and tests only.
- The request inspector (`bridgex-debug`) records traffic, including credentials, on the machine that runs it. Do not expose its UI without authentication.
- Public tunnels are reachable by anyone who knows the URL. Protect sensitive services with their own authentication.

## Supported versions

Only the latest release receives fixes.
