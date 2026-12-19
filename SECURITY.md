# Security Policy

deedar stores one unit of work as a content-addressed deed, appends it to
an RFC 9162 Merkle log, and can sign log heads with an Ed25519 host key.
This policy lists the versions that receive fixes and how to report a
vulnerability in private.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.9.x | Yes |
| 0.8.x | Yes |
| main | Yes |
| older | No |

## Trust boundaries

- The content-addressed deed store names bytes and deeds by digest. A digest is the identity of those bytes only after the reader computes it.
- Ed25519 host signing keys and the layout signer allowlist decide which keys may sign heads, sidecars, and satchel manifests. A store whose layout says `attestation = required` does not accept this host's own key through `deedar host accept`.
- RFC 9162 Merkle log inclusion and consistency proofs show that a deed sat in a log whose head the reader already kept. They do not choose the signer allowlist.
- Cap'n Proto wire framing (`schema/deedar.capnp`) is the shape of deeds and log records. A frame that does not match that schema is not a deed.
- The MCP server (`deedar-mcp`) answers questions about a store the caller already opened. It is a read-only surface and does not mint deeds or hold the host signing key.

## Reporting a vulnerability

Send a private report to [rgoswami@ieee.org](mailto:rgoswami@ieee.org).

Include the affected version or git SHA, a reproducer, and the impact.

Do not open a public GitHub issue for a vulnerability report.
