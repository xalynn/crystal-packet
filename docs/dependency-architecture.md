# Dependency Architecture - crystal-packet

Impacket dependency analysis for the Windows authentication protocol stack.
Maps every Impacket module needed to build tools like smbclient, psexec,
wmiexec, atexec, secretsdump, and what external tools (netexec, smbmap)
rely on from Impacket. This informs the Crystal shard build order.

---

## Layer 0 - Foundation

| Impacket module | Purpose | Crystal shard |
|---|---|---|
| `structure.py` | Binary packing/unpacking for all wire structs | **crystal-structure** |
| `pyasn1` (external) | ASN.1 DER/BER encoding/decoding | **crystal-structure** |
| `uuid.py` | GUID manipulation for RPC interface IDs | Utility module in crystal-dcerpc |
| `crypto.py` | `transformKey`, AES-CMAC - shared crypto helpers | Per-shard crypto modules |
| `nt_errors.py` / `system_errors.py` | NTSTATUS and Win32 error code mappings | Shared constants module |

`structure.py` is imported by every other module in Impacket. `pyasn1` is
an external dependency used by Kerberos, SPNEGO, LDAP, and indirectly by
SMB (via SPNEGO session setup) and DRSUAPI (via Kerberos ticket decoding).

In Crystal, both are unified into **crystal-structure** - the single
serialization layer providing two encoding modes:

1. **Binary struct packing** - little-endian fields, offset/length pairs,
   flat packing for NTLM, SMB2/3, DCE/RPC NDR
2. **ASN.1 DER/BER encoding** - tag-length-value encoding for Kerberos,
   SPNEGO, and LDAP

This eliminates Impacket's split between `structure.py` (internal) and
`pyasn1` (external dependency). Built from scratch for this project.

---

## Layer 1 - Authentication

### NTLM - `crystal-ntlm`

**Impacket source:** `impacket/ntlm.py`
**Dependencies:** `structure.py` + Cryptodome (DES, MD4, MD5, HMAC, RC4)

Provides:
- Type 1 (Negotiate), Type 2 (Challenge), Type 3 (Authenticate) messages
- `computeResponseNTLMv2()` - challenge response computation
- `compute_nthash()` - password → NT hash
- NTLMv2 session key derivation
- Session signing and sealing key generation

Used by SMBv1, SMBv2/3, DCE/RPC, and LDAP for NTLM authentication.

NTLMv1 is **out of scope** - deprecated and removed in Windows 11 24H2 /
Server 2025.

### Kerberos - `crystal-krb5`

**Impacket source:** `impacket/krb5/` (six internal modules)

| Module | Purpose | Internal deps |
|---|---|---|
| `constants.py` | Encryption types, ticket flags, principal types | None |
| `types.py` | `Principal`, `KerberosTime`, `Ticket` | None |
| `crypto.py` | Key derivation, encrypt/decrypt per enctype | `constants` |
| `asn1.py` | ASN.1 definitions for AS/TGS/AP messages | `constants` + pyasn1 |
| `gssapi.py` | GSS-API wrappers, `KRB5_AP_REQ`, checksums | `structure`, `constants`, `crypto` |
| `kerberosv5.py` | TGT/TGS acquisition, `sendReceive()` | All above + `spnego`, `smbconnection` |
| `ccache.py` | Credential cache file loading | `structure`, `crypto`, `constants`, `types`, `asn1` |
| `keytab.py` | Keytab file parsing | `structure` |

External: pyasn1 (heavy use), Cryptodome (AES, DES3, HMAC, PBKDF2, SHA)

### SPNEGO - `crystal-spnego`

**Impacket source:** `impacket/spnego.py`
**Dependencies:** `ntlm.py` + Cryptodome RC4

Wraps NTLM and Kerberos tokens in SPNEGO (GSS-API) negotiation envelopes.
Both SMBv1 and SMBv2/3 use SPNEGO to negotiate between NTLM and Kerberos.

Key classes: `SPNEGO_NegTokenInit`, `SPNEGO_NegTokenResp`

Depends on **both** crystal-ntlm and crystal-krb5 - builds after both
Layer 1 auth shards are complete.

---

## Layer 2 - Transport Protocols

### SMB2/3 - `crystal-smb2`

**Impacket source:** `smbconnection.py`, `smb3.py`, `smb3structs.py`, `nmb.py`

| Module | Purpose | Dependencies |
|---|---|---|
| `smb3structs.py` | SMB2/3 structure definitions, constants | None (pure data) |
| `smb3.py` | SMBv2/3 protocol implementation | `ntlm`, `spnego`, `krb5.gssapi`, `smb3structs`, `nmb`, `uuid`, `crypto` + AES |
| `smbconnection.py` | High-level facade, dialect negotiation | `smb3`, `nmb`, `ntlm` |
| `nmb.py` | NetBIOS over TCP (session transport) | `structure` |

SMBv1 (`smb.py`) is **out of scope** - focus on SMB2/3 dialects only.

### DCE/RPC - `crystal-dcerpc`

**Impacket source:** `impacket/dcerpc/v5/`

| Module | Purpose | Dependencies |
|---|---|---|
| `enum.py` | Enumeration base class | None |
| `ndr.py` | NDR encoding/decoding (marshaling) | `uuid` |
| `dtypes.py` | RPC data types (`RPC_UNICODE_STRING`, `RPC_SID`, etc.) | `ndr`, `structure` |
| `rpcrt.py` | RPC runtime - marshaling, auth levels, bind/request | `ntlm`, `krb5`, `structure`, `uuid`, `ndr`, `dtypes` |
| `transport.py` | Transport factory (SMB pipe, TCP, HTTP) | `rpcrt`, `smbconnection`, `ntlm` |

---

## Layer 3 - RPC Service Interfaces

Built on top of DCE/RPC. Each tool pulls in different service modules:

| RPC Interface | Impacket module | Used by | Purpose |
|---|---|---|---|
| SCMR | `scmr.py` | psexec | Service Control Manager - create/start/delete services |
| TSCH | `tsch.py` | atexec | Task Scheduler - create/run scheduled tasks |
| SAMR | `samr.py` | smbclient, secretsdump | SAM - user/group enum, password changes |
| DRSUAPI | `drsuapi.py` | secretsdump | DRS - DCSync, NTDS.dit replication |
| RRP | `rrp.py` | secretsdump | Remote Registry - SAM/LSA hive access |
| SRVS | `srvs.py` | smbclient | Server Service - share enumeration |
| EPM | `epm.py` | secretsdump | Endpoint Mapper - locate RPC services |
| WKST | `wkst.py` | secretsdump | Workstation Service |
| DCOM/WMI | `dcomrt.py`, `wmi.py`, `oaut.py` | wmiexec, secretsdump | DCOM/WMI execution |

### Supporting modules for secretsdump

| Module | Purpose |
|---|---|
| `winregistry.py` | Windows registry hive parsing (SAM/LSA/SECURITY) |
| `dpapi.py` | DPAPI - LSA secret decryption |
| `ese.py` | Extensible Storage Engine - NTDS.dit database parsing |

---

## Tool → Minimum Module Set

| Tool | Auth | Transport | RPC Services |
|---|---|---|---|
| **smbclient** | NTLM + Krb5 + SPNEGO | SMB2/3 + NetBIOS | samr, srvs |
| **psexec** | NTLM + Krb5 + SPNEGO | SMB2/3 + DCE/RPC | scmr |
| **wmiexec** | NTLM + Krb5 + SPNEGO | SMB2/3 + DCE/RPC + DCOM | dcomrt, wmi, oaut |
| **atexec** | NTLM + Krb5 + SPNEGO | DCE/RPC | tsch |
| **secretsdump** | NTLM + Krb5 + SPNEGO | SMB2/3 + DCE/RPC + DCOM + LDAP | scmr, rrp, samr, drsuapi, epm, wkst, wmi + winregistry, dpapi, ese |
| **netexec/smbmap** | Same as smbclient | Same as smbclient | Varies by feature |

---

## Crypto Dependencies (all layers)

All tools ultimately depend on these cryptographic primitives:

| Primitive | Used for | Impacket source |
|---|---|---|
| MD4 | NT hash computation | `ntlm.py` |
| MD5 / HMAC-MD5 | NTLMv2 response, session keys | `ntlm.py` |
| DES | LM hash (legacy), `transformKey` 7→8 byte expansion | `ntlm.py`, `crypto.py` |
| RC4 (ARC4) | NTLM session key encryption, SPNEGO | `ntlm.py`, `spnego.py` |
| AES-128/256 | SMB3 session encryption, Kerberos enctypes | `smb3.py`, `krb5/crypto.py` |
| DES3 | Kerberos enctype | `krb5/crypto.py` |
| HMAC-SHA1/SHA256 | Kerberos key derivation | `krb5/crypto.py` |
| PBKDF2 | Kerberos string-to-key | `krb5/crypto.py` |
| AES-CMAC | SMB3 signing | `crypto.py` |

In Crystal, all of these come from OpenSSL `lib` bindings - no external
crypto shard required.

---

## Shard Build Order

```
crystal-structure                          Layer 0 - foundation
    ↓
crystal-ntlm    crystal-krb5              Layer 1 - auth (parallel)
    ↓                ↓
        crystal-spnego                     Layer 1 - negotiation wrapper
             ↓
    crystal-smb2   crystal-dcerpc          Layer 2 - transport (parallel)
             ↓
    smbclient / psexec / secretsdump       Layer 3 - tools
```

Build order flows top to bottom. Layer 1 auth shards can be built in
parallel. crystal-spnego gates Layer 2. Layer 2 transport shards can
be built in parallel. Layer 3 tools require all prior layers.

---

## Impacket Module → Crystal Shard Mapping (complete)

| Impacket path | Crystal shard |
|---|---|
| `impacket/structure.py` | crystal-structure |
| `impacket/ntlm.py` | crystal-ntlm |
| `impacket/spnego.py` | crystal-spnego |
| `impacket/krb5/*` | crystal-krb5 |
| `impacket/smb3.py`, `smb3structs.py`, `smbconnection.py`, `nmb.py` | crystal-smb2 |
| `impacket/dcerpc/v5/*` | crystal-dcerpc |
| `impacket/crypto.py` | Distributed across shards |
| `impacket/uuid.py` | crystal-dcerpc (utility) |
| `impacket/nt_errors.py`, `system_errors.py` | Shared constants module |
| `impacket/winregistry.py`, `dpapi.py`, `ese.py` | crystal-dcerpc or tool-level |
