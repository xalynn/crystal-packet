# crystal-impacket

A Crystal port of the AD-relevant protocol stack from [Impacket](https://github.com/fortra/impacket), built as a suite of independent shards.

**Status: Research and scoping. Implementation starts after sysrift v1.0 hits feature completion.**

---

## Why

Impacket is one of the most widely used offensive security libraries out there. It implements NTLM, Kerberos, SMB2/3, and DCE/RPC entirely on Linux. These aren't Windows-specific protocols. They're open specifications. Impacket proves that. So does Samba. So does every Linux workstation joined to an Active Directory domain.

Crystal's shard ecosystem has nothing for SMB, Kerberos, DCE/RPC, or pass-the-hash NTLM. This project fills that gap. Every field offset, flag bit, and crypto constant is sourced to the spec before it goes into the codebase.

The other thing Crystal gives you is static binary output. Impacket needs a Python interpreter and a pip dependency chain. This compiles to a single musl-linked binary with zero runtime dependencies. Drop it on a box and run it.

---

## Shard Architecture

<p align="center">
  <img src="docs/dependency-architecture.svg" alt="crystal-packet dependency architecture" width="800">
</p>

Each shard is its own repository and can be used independently. `crystal-ntlm` on its own covers NTLMv2 auth for any transport. `crystal-smb2` handles file ops without pulling in the full DCE/RPC stack.

**crystal-structure** sits at the bottom of everything. It's a custom serialization framework with two encoding modes:
- Binary struct packing for NTLM, SMB2/3, and DCE/RPC (little-endian, offset/length pairs, NDR alignment)
- ASN.1 DER/BER encoding for Kerberos, SPNEGO, and LDAP (tag-length-value, strict DER for Kerberos, relaxed BER for LDAP)

Every shard above Layer 0 depends on it.

---

## Protocol Specifications

Every implementation decision traces to a specific section of an authoritative spec. This isn't aspirational, it's enforced.

### IETF RFCs
| RFC | Protocol |
|-----|----------|
| [RFC 1321](https://www.rfc-editor.org/rfc/rfc1321) | MD4 (NT hash computation) |
| [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) | HMAC (NTLMv2 crypto) |
| [RFC 2743](https://www.rfc-editor.org/rfc/rfc2743) | GSS-API v2 |
| [RFC 3961](https://www.rfc-editor.org/rfc/rfc3961) | Kerberos encryption and checksum specs |
| [RFC 3962](https://www.rfc-editor.org/rfc/rfc3962) | AES encryption for Kerberos 5 |
| [RFC 4120](https://www.rfc-editor.org/rfc/rfc4120) | Kerberos Network Authentication Service V5 |
| [RFC 4121](https://www.rfc-editor.org/rfc/rfc4121) | Kerberos V5 GSS-API Mechanism v2 |
| [RFC 4178](https://www.rfc-editor.org/rfc/rfc4178) | SPNEGO |

### Microsoft Open Specifications
| Spec | Protocol |
|------|----------|
| [MS-NLMP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/) | NTLM Authentication Protocol |
| [MS-KILE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/) | Kerberos Protocol Extensions |
| [MS-PAC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/) | Privilege Attribute Certificate |
| [MS-SFU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/) | Kerberos S4U2Self / S4U2Proxy |
| [MS-SPNG](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-spng/) | SPNEGO Extension |
| [MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/) | SMB Protocol Versions 2 and 3 |
| [MS-RPCE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) | Remote Procedure Call Protocol Extensions |
| [MS-SAMR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/) | Security Account Manager Remote Protocol |
| [MS-LSAD](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/) | Local Security Authority Remote Protocol |
| [MS-SCMR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/) | Service Control Manager Remote Protocol |
| [MS-DRSR](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/) | Directory Replication Service Remote Protocol |
| [C706](https://pubs.opengroup.org/onlinepubs/9629399/toc.htm) | DCE 1.1: Remote Procedure Call |

Full specification map with section-level references: [docs/specification-map.md](docs/specification-map.md)

---

## Existing Crystal Ecosystem

Research into what already exists and where this project diverges.

**[spider-gazelle/bindata](https://github.com/spider-gazelle/bindata)** was evaluated as the serialization layer. It handles endianness, length-prefixed fields, bit fields, and ASN.1 BER. The problem is that the protocols in this project need tighter control over wire encoding than bindata's DSL gives you. NTLM offset/length payload pairs, SMB2 compound message chaining, DCE/RPC NDR alignment, and Kerberos DER strict-mode all need serialization behavior that would mean fighting the library instead of using it. crystal-structure is built from scratch to serve these protocols directly.

**[spider-gazelle/ntlm](https://github.com/spider-gazelle/ntlm)** implements NTLM Type 1/2/3 messages for HTTP Negotiate flows. Used as a reference for message framing patterns. crystal-ntlm goes further into the AD attack surface: pass-the-hash, MIC computation, session key derivation, signing, sealing, and non-HTTP transports (SMB, DCE/RPC, LDAP).

---

## Validation

Every crypto function and message structure passes three layers before it's considered done:

1. **Spec test vectors** - MS-NLMP Appendix B, RFC 4120 Appendix B, etc. Known inputs, expected output bytes. Crystal specs assert byte-exact matches.

2. **Impacket byte comparison** - same inputs to both implementations, compare wire output byte for byte.

3. **Live wire capture** - Wireshark/Zeek captures from a real AD environment to catch behavior the spec permits but doesn't mandate.

---

## Current Status

| Shard | Status |
|-------|--------|
| crystal-structure | Scoping |
| crystal-ntlm | Scoping |
| crystal-krb5 | Backlog |
| crystal-spnego | Backlog |
| crystal-smb2 | Backlog |
| crystal-dcerpc | Backlog |

---

## Contributing

Early development. If you're working in offensive security tooling, detection engineering, or AD protocol research and want to contribute, open an issue.

---

## License

[LGPL-3.0](LICENSE)
