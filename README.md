# URI Audit

Edge developer utility for inspecting URIs across **RFC 3986** and **WHATWG URL** parsers.

## Features
- **Parser-Differential Detection**: Flags host mismatches between RFC 3986 and WHATWG URL parsing (e.g., backslash authority confusion).
- **SSRF & Open-Redirect Checks**: Detects private IPv4 ranges, hex/octal/decimal obfuscated IPs, IPv6-mapped loopback, embedded userinfo (`@`), and dangerous schemes.
- **HTTP Parameter Pollution**: Lists decoded query parameters and highlights duplicate keys.
- **Allowlist & Digest**: Optional wildcard host allowlist check plus canonical URI SHA-256 hash.

## API
- `GET /health` -> `{"ok":true}`
- `POST /api/inspect` -> JSON body `{"uri": "https://...", "allowlist": "*.example.com"}`