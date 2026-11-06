# Internal TLS fork provenance

This package is an internally maintained TLS 1.3 server fork based on
[XTLS/REALITY](https://github.com/XTLS/REALITY), pinned at commit
`83f621788ca88b83179810b12baa7ae518aacb83` (2026-10-14). That source is
itself based on Go's `crypto/tls` package and is distributed under the
Mozilla Public License 2.0, with Go-origin files retaining the Go BSD license.

Tunnel does **not** import `github.com/xtls/reality` or use its module as a
runtime engine. The source is copied into `internal/reality/tls`, where Tunnel
owns the package path, integration, configuration, tests, and security updates.

## Local changes

- Package imports are rewritten to Tunnel's internal package paths.
- Optional PROXY protocol support and the uTLS-based post-handshake probing
  helper are excluded; Tunnel's fixed fallback target is configured by the
  outer REALITY adapter.
- The upstream server's hybrid-key-share gate is relaxed to accept either
  `X25519MLKEM768` or a standalone X25519 share. Current Xray clients use the
  hybrid share; the standalone share remains a compatibility path.
- The listener adapter validates Tunnel configuration and applies explicit
  handshake/fallback deadlines; the Phase 0 adapter disables TLS session tickets.
- The REALITY handshake does not replay a target's NewSessionTicket length marker
  as a one-byte handshake message, and missing optional fingerprint hints never
  block an authenticated handshake.
- No Xray binary or Xray-core module is linked into Tunnel.

## Update policy

For each Go security release and at least monthly:

1. Review Go's `crypto/tls` security fixes for the current supported toolchain.
2. Review XTLS/REALITY changes affecting the TLS 1.3 server handshake, ML-KEM,
   Ed25519 REALITY certificates, ClientHello parsing, and fallback handling.
3. Rebase only the required fixes into this internal fork, retaining this
   provenance record and both license files.
4. Run unit tests, fuzz regressions, race tests, and the pinned external Xray
   interoperability job before merging.

Do not update this fork by changing the module import to an external REALITY
package. Any source update must be reviewed as Tunnel-owned TLS code.
