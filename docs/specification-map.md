# Specification Map - crystal-packet

Every shard mapped to its authoritative specification documents.
Hierarchy: **spec > wire capture > impacket source**. When in doubt,
the spec is correct and impacket is a reference implementation.

---

## Layer 0 - crystal-structure

The serialization foundation for the entire project. Provides two encoding
modes used by all shards above it:

### Mode 1 - Binary struct encoding

For flat wire protocols: NTLM, SMB2/3, DCE/RPC NDR.

No single governing specification - the encoding rules are inherited from
the protocols it serves:

- Little-endian integer encoding by default ([MS-SMB2], [MS-NLMP], [MS-RPCE])
- Big-endian override per-field (NetBIOS length headers)
- Byte-aligned field packing with explicit padding where specs require it
- Variable-length fields with offset/length pairs (NTLM AV_PAIRs, SMB2 buffers)
- Round-trip fidelity: `decode(encode(msg)) == msg` for all wire structs

Replaces both Impacket's `Structure` class and spider-gazelle's `bindata`.

### Mode 2 - ASN.1 DER/BER encoding

For tag-length-value protocols: Kerberos, SPNEGO, LDAP.

| Document | Title | Relevance | Link |
|---|---|---|---|
| **ITU-T X.690** | ASN.1: BER/DER encoding rules | TLV encoding, constructed vs primitive types, length forms | - (paywalled, but rules are documented in RFC 4120 and freely available references) |
| **ITU-T X.680** | ASN.1: Specification of basic notation | Type system (SEQUENCE, INTEGER, OCTET STRING, etc.) | - (paywalled) |
| **RFC 4120 Appendix A** | Kerberos V5 ASN.1 module | Complete ASN.1 type definitions for all Kerberos messages - the practical substitute for X.680/X.690 | [View](https://www.rfc-editor.org/rfc/rfc4120#appendix-A) |
| **RFC 4178 § 4** | SPNEGO token ASN.1 definitions | NegTokenInit, NegTokenResp type definitions | [View](https://www.rfc-editor.org/rfc/rfc4178#section-4) |
| **RFC 4511 § 4** | LDAP Protocol ASN.1 definitions | LDAPMessage, SearchRequest, BindRequest, etc. | [View](https://www.rfc-editor.org/rfc/rfc4511#section-4) |

**DER** (Distinguished Encoding Rules) - strict subset of BER. One
canonical encoding per value. Used by Kerberos and SPNEGO.

**BER** (Basic Encoding Rules) - superset of DER. Allows indefinite-length
encoding, non-canonical forms. Used by LDAP.

crystal-structure must support both. DER is required first (crystal-krb5
and crystal-spnego). BER extends it later (crystal-ldap, future scope).

#### ASN.1 tag types required

Only a subset of the full X.690 tag universe is needed:

| Tag | Type | Used by |
|---|---|---|
| 0x01 | BOOLEAN | Kerberos |
| 0x02 | INTEGER | Kerberos, LDAP |
| 0x03 | BIT STRING | Kerberos (ticket flags) |
| 0x04 | OCTET STRING | Kerberos, SPNEGO, LDAP |
| 0x06 | OID | SPNEGO (mechtype lists) |
| 0x0A | ENUMERATED | Kerberos, LDAP |
| 0x18 | GeneralizedTime | Kerberos (timestamps) |
| 0x30 | SEQUENCE / SEQUENCE OF | All three |
| 0x31 | SET / SET OF | Kerberos |
| 0x60-0x7E | APPLICATION tags | Kerberos (message wrappers) |
| 0xA0-0xBE | CONTEXT tags (explicit/implicit) | All three |

#### Consumers

| Shard | Encoding | What it encodes |
|---|---|---|
| **crystal-krb5** | DER | AS_REQ, AS_REP, TGS_REQ, TGS_REP, AP_REQ, AP_REP, KRB_ERROR, Ticket, Authenticator, EncryptedData |
| **crystal-spnego** | DER | NegTokenInit, NegTokenResp |
| **crystal-ldap** (future) | BER | LDAPMessage, SearchRequest, BindRequest, SearchResultEntry |
| **crystal-dcerpc** | DER (indirect) | DRSUAPI decodes Kerberos tickets in replication data - calls crystal-krb5 |
| **crystal-smb2** | DER (indirect) | SESSION_SETUP carries SPNEGO tokens - calls crystal-spnego |

---

## Layer 1 - Authentication

### crystal-ntlm

#### Primary specification

| Document | Title | Link |
|---|---|---|
| **[MS-NLMP]** | NT LAN Manager (NTLM) Authentication Protocol | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/) |

Key sections:
- **§ 2.2** - Message syntax (Type 1, 2, 3 structures)
- **§ 2.2.2.1** - `NEGOTIATE_MESSAGE` (Type 1)
- **§ 2.2.2.2** - `CHALLENGE_MESSAGE` (Type 2)
- **§ 2.2.2.3** - `AUTHENTICATE_MESSAGE` (Type 3)
- **§ 2.2.2.5** - `NegotiateFlags` (32 flag bits)
- **§ 2.2.2.7** - `AV_PAIR` structures (target info)
- **§ 2.2.2.9** - `NTLMv2_CLIENT_CHALLENGE` (temp/blob)
- **§ 2.2.2.10** - `VERSION` structure
- **§ 3.3** - NTLMv2 authentication (the auth algorithm)
- **§ 3.3.1** - NTLMv2: `NTOWFv2` (NT hash derivation)
- **§ 3.3.2** - NTLMv2: `ComputeResponse` (challenge response)
- **§ 3.4.4** - Session security (signing, sealing)
- **§ 3.4.4.2** - Key exchange (session key encryption with RC4)
- **Appendix B** - Test vectors (known-answer validation)

#### Supporting specifications

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[MS-ERREF]** | Windows Error Codes | NTSTATUS codes in NTLM error responses | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/) |

#### Crypto primitives required

| Primitive | Specification | Usage | Link |
|---|---|---|---|
| MD4 | RFC 1321 (MD5, but MD4 is same family) | `NTOWFv2` - password → NT hash | [View](https://www.rfc-editor.org/rfc/rfc1321) |
| MD5 | RFC 1321 | Channel binding hash | [View](https://www.rfc-editor.org/rfc/rfc1321) |
| HMAC-MD5 | RFC 2104 | `NTOWFv2`, `ComputeResponse`, session key | [View](https://www.rfc-editor.org/rfc/rfc2104) |
| RC4 | (no RFC - RSA proprietary, documented in MS-NLMP) | Session key encryption, seal key | - |
| DES | FIPS 46-3 | `transformKey` (7→8 byte expansion) - LM compat only | [View](https://csrc.nist.gov/pubs/fips/46-3/final) |
| CRC32 | - | NTLM signature version 1 (legacy, may be out of scope) | - |

---

### crystal-krb5

#### Primary specifications

| Document | Title | Link |
|---|---|---|
| **RFC 4120** | The Kerberos Network Authentication Service (V5) | [View](https://www.rfc-editor.org/rfc/rfc4120) |
| **[MS-KILE]** | Kerberos Protocol Extensions | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/) |

**RFC 4120** key sections:
- **§ 5.2** - Ticket and authenticator definitions (ASN.1)
- **§ 5.2.7.2** - `EncryptedData` container
- **§ 5.3** - Ticket structure
- **§ 5.4.1** - `KRB_AS_REQ` / `KRB_AS_REP` (initial TGT request)
- **§ 5.4.2** - `KRB_TGS_REQ` / `KRB_TGS_REP` (service ticket request)
- **§ 5.5.1** - `KRB_AP_REQ` (application request)
- **§ 5.5.2** - `KRB_AP_REP` (application reply)
- **§ 5.9.1** - `KRB_ERROR` message
- **§ 7.5.1** - Key usage numbers
- **Appendix A** - ASN.1 module (complete type definitions)
- **Appendix B** - Test vectors

**[MS-KILE]** key sections:
- **§ 2.2.1** - KERB_VALIDATION_INFO
- **§ 2.2.10** - Extended error codes
- **§ 3.3.5.4** - AS-REQ processing with PA-DATA
- **§ 3.4.5** - Pre-authentication (encrypted timestamp)

#### Kerberos crypto specifications

| Document | Title | Relevance | Link |
|---|---|---|---|
| **RFC 3961** | Encryption and Checksum Specifications for Kerberos 5 | Enctype framework, nfold, key derivation | [View](https://www.rfc-editor.org/rfc/rfc3961) |
| **RFC 3962** | AES Encryption for Kerberos 5 | AES128-CTS-HMAC-SHA1-96, AES256-CTS-HMAC-SHA1-96 | [View](https://www.rfc-editor.org/rfc/rfc3962) |
| **RFC 4757** | RC4-HMAC Kerberos Encryption Type | RC4-HMAC (enctype 23), key usage mapping, errata | [View](https://www.rfc-editor.org/rfc/rfc4757) |
| **RFC 6113** | FAST Negotiation for Kerberos | KRB-FX-CF2, PRF+ key combination | [View](https://www.rfc-editor.org/rfc/rfc6113) |
| **RFC 4493** | The AES-CMAC Algorithm | AES-CMAC for integrity | [View](https://www.rfc-editor.org/rfc/rfc4493) |
| **RFC 4615** | The AES-CMAC-PRF-128 Algorithm | PRF for key derivation | [View](https://www.rfc-editor.org/rfc/rfc4615) |

#### GSS-API / token format

| Document | Title | Relevance | Link |
|---|---|---|---|
| **RFC 4121** | The Kerberos Version 5 GSS-API Mechanism: Version 2 | Token format, MIC, wrap tokens | [View](https://www.rfc-editor.org/rfc/rfc4121) |
| **RFC 1964** | The Kerberos Version 5 GSS-API Mechanism | Legacy token format (DES/RC4) | [View](https://www.rfc-editor.org/rfc/rfc1964) |
| **RFC 2743** | GSS-API Version 2 Update 1 | GSS-API framework | [View](https://www.rfc-editor.org/rfc/rfc2743) |

#### Kerberos extensions

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[MS-PAC]** | Privilege Attribute Certificate Data Structure | PAC in tickets - authorization data | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/) |
| **[MS-SFU]** | Kerberos Protocol Extensions: S4U and Constrained Delegation | S4U2Self, S4U2Proxy | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/) |
| **RFC 4556** | PKINIT | Public key pre-authentication (future scope) | [View](https://www.rfc-editor.org/rfc/rfc4556) |

**[MS-PAC]** key sections:
- **§ 2.2** - PAC structure layout
- **§ 2.4** - `PAC_INFO_BUFFER` types (logon info, server checksum, etc.)
- **§ 2.5** - `KERB_VALIDATION_INFO` (user SIDs, group memberships)
- **§ 2.6** - `PAC_CREDENTIAL_INFO` (supplemental credentials)
- **§ 2.8** - Server and KDC signature validation

#### Credential cache / keytab formats

| Document | Title | Relevance |
|---|---|---|
| MIT Kerberos ccache format | (no RFC - de facto standard from MIT krb5) | `.ccache` file parsing |
| MIT Kerberos keytab format | (no RFC - de facto standard from MIT krb5) | `.keytab` file parsing |

Note: ccache and keytab formats are not formally specified in any RFC.
The authoritative source is the MIT Kerberos source code. Impacket's
`ccache.py` and `keytab.py` reverse-engineer these formats.

#### ASN.1 encoding

Provided by crystal-structure (Layer 0). Kerberos uses DER encoding
exclusively. All ASN.1 type definitions are in RFC 4120 Appendix A.
See Layer 0 spec table for full ASN.1 specification references.

---

### crystal-spnego

#### Primary specifications

| Document | Title | Link |
|---|---|---|
| **RFC 4178** | The Simple and Protected GSS-API Negotiation Mechanism (SPNEGO) | [View](https://www.rfc-editor.org/rfc/rfc4178) |
| **[MS-SPNG]** | Simple and Protected GSS-API Negotiation Mechanism (SPNEGO) Extension | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-spng/) |

**RFC 4178** key sections:
- **§ 4.1** - `NegTokenInit` (initial token from client)
- **§ 4.2** - `NegTokenResp` / `NegTokenTarg` (server response)
- **§ 4.2.1** - `negResult` values (accept, reject, incomplete)

**[MS-SPNG]** key sections:
- **§ 2.2.1** - `NegTokenInit2` (Microsoft extension with hints)
- **§ 3.1** - Negotiation state machine
- **§ 3.2** - MechType OID list ordering (NTLM vs Kerberos priority)

#### OIDs

| OID | Name | Source |
|---|---|---|
| 1.2.840.113554.1.2.2 | Kerberos 5 | RFC 4121 |
| 1.2.840.48018.1.2.2 | Kerberos 5 (legacy/MS) | [MS-KILE] |
| 1.3.6.1.4.1.311.2.2.10 | NTLMSSP | [MS-NLMP] |
| 1.3.6.1.5.5.2 | SPNEGO | RFC 4178 |

---

## Layer 2 - Transport

### crystal-smb2

#### Primary specification

| Document | Title | Link |
|---|---|---|
| **[MS-SMB2]** | Server Message Block (SMB) Protocol Versions 2 and 3 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/) |

Key sections:
- **§ 2.2.1** - SMB2 header structure
- **§ 2.2.2** - `SMB2 ERROR` response
- **§ 2.2.3 / 2.2.4** - `NEGOTIATE` request/response
- **§ 2.2.5 / 2.2.6** - `SESSION_SETUP` request/response
- **§ 2.2.7 / 2.2.8** - `LOGOFF` request/response
- **§ 2.2.9 / 2.2.10** - `TREE_CONNECT` request/response
- **§ 2.2.11 / 2.2.12** - `TREE_DISCONNECT`
- **§ 2.2.13 / 2.2.14** - `CREATE` request/response (file open)
- **§ 2.2.15 / 2.2.16** - `CLOSE`
- **§ 2.2.19 / 2.2.20** - `READ` request/response
- **§ 2.2.21 / 2.2.22** - `WRITE` request/response
- **§ 2.2.31 / 2.2.32** - `IOCTL` request/response
- **§ 2.2.33 / 2.2.34** - `QUERY_DIRECTORY`
- **§ 2.2.37 / 2.2.38** - `QUERY_INFO` / `SET_INFO`
- **§ 3.2.4.1.1** - Dialect negotiation algorithm
- **§ 3.2.5.3.1** - Session signing key derivation
- **§ 3.3.5.4** - Encryption (SMB 3.0+)

#### Dialect versions

| Dialect | Value | Spec reference |
|---|---|---|
| SMB 2.0.2 | 0x0202 | [MS-SMB2] § 2.2.3 |
| SMB 2.1 | 0x0210 | [MS-SMB2] § 2.2.3 |
| SMB 3.0 | 0x0300 | [MS-SMB2] § 2.2.3 |
| SMB 3.0.2 | 0x0302 | [MS-SMB2] § 2.2.3 |
| SMB 3.1.1 | 0x0311 | [MS-SMB2] § 2.2.3 |

#### Supporting specifications

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[MS-ERREF]** | Windows Error Codes | NTSTATUS values in SMB2 responses | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/) |
| **[MS-FSCC]** | File System Control Codes | File attributes, file system info classes | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/) |
| **[MS-DTYP]** | Windows Data Types | SID, ACL, SECURITY_DESCRIPTOR | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/) |
| **RFC 1001** | NetBIOS Service on TCP/UDP: Concepts and Methods | NetBIOS name encoding (§ 4) | [View](https://www.rfc-editor.org/rfc/rfc1001) |
| **RFC 1002** | NetBIOS Service on TCP/UDP: Detailed Specifications | NetBIOS session service, name resolution | [View](https://www.rfc-editor.org/rfc/rfc1002) |

#### SMB3 crypto

| Primitive | Specification | Usage | Link |
|---|---|---|---|
| AES-128-CMAC | RFC 4493 | SMB 3.0 signing | [View](https://www.rfc-editor.org/rfc/rfc4493) |
| AES-128-CCM | NIST SP 800-38C | SMB 3.0/3.0.2 encryption | [View](https://csrc.nist.gov/pubs/sp/800/38/c/final) |
| AES-128-GCM | NIST SP 800-38D | SMB 3.1.1 encryption | [View](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| AES-256-CMAC | RFC 4493 | SMB 3.1.1 signing (with SHA-512 KDF) | [View](https://www.rfc-editor.org/rfc/rfc4493) |
| AES-256-GCM | NIST SP 800-38D | SMB 3.1.1 encryption | [View](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| SHA-256 | FIPS 180-4 | Pre-auth integrity hash (SMB 3.1.1) | [View](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| SHA-512 | FIPS 180-4 | KDF input (SMB 3.1.1) | [View](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| HMAC-SHA256 | RFC 2104 | Session key derivation (SP 800-108 Counter Mode) | [View](https://www.rfc-editor.org/rfc/rfc2104) |

#### Key derivation

| Context | Specification | Usage | Link |
|---|---|---|---|
| NIST SP 800-108 | KDF in Counter Mode | SMB 3.x signing/encryption key derivation | [View](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final) |

---

### crystal-dcerpc

#### Primary specifications

| Document | Title | Link |
|---|---|---|
| **[MS-RPCE]** | Remote Procedure Call Protocol Extensions | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) |
| **[C706]** | DCE 1.1: Remote Procedure Call | [View](https://pubs.opengroup.org/onlinepubs/9629399/) |

**[C706]** (the foundational DCE/RPC spec):
- **§ 12** - RPC PDU (Protocol Data Unit) encodings
- **§ 12.6** - Connection-oriented RPC PDU formats
- **§ 13** - RPC authentication services
- **§ 14** - NDR (Transfer Syntax / Network Data Representation)
- **§ 14.2** - NDR primitive types and alignment
- **§ 14.2.2** - Alignment rules
- **§ 14.3** - NDR constructed types (arrays, structs, unions)
- **§ 14.3.7** - Constructed type alignment
- **Appendix E** - Endpoint mapper (EPM) interface

**[MS-RPCE]** key sections:
- **§ 2.2.2** - PDU types (bind, bind_ack, request, response, fault)
- **§ 3.3.1.5.3** - Authentication level negotiation
- **§ 2.2.6** - Type serialization version 1
- **§ 3.2.1.5.1** - Fragmentation and reassembly

#### NDR encoding

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[C706] § 14** | NDR Transfer Syntax | Canonical NDR spec | [View](https://pubs.opengroup.org/onlinepubs/9629399/) |
| **[MS-RPCE] § 2.2.6** | Type Serialization v1 | Microsoft NDR extensions | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) |
| **[MS-DTYP]** | Windows Data Types | `RPC_UNICODE_STRING`, `RPC_SID`, `GUID`, etc. | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/) |

#### RPC authentication

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[MS-RPCE] § 3.3** | Security provider negotiation | Auth type/level selection | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) |
| **[MS-NLMP]** | NTLM | RPC_C_AUTHN_WINNT (auth type 10) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/) |
| **[MS-KILE]** | Kerberos | RPC_C_AUTHN_GSS_NEGOTIATE (auth type 9) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/) |
| **RFC 2743** | GSS-API | Security context framework | [View](https://www.rfc-editor.org/rfc/rfc2743) |

---

## Layer 3 - RPC Service Interfaces

### Service Control Manager - psexec

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-SCMR]** | Service Control Manager Remote Protocol | `ROpenSCManagerW`, `RCreateServiceW`, `RStartServiceW`, `RDeleteService`, `RControlService` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/) |

### Task Scheduler - atexec

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-TSCH]** | Task Scheduler Service Remoting Protocol | `SchRpcRegisterTask`, `SchRpcRun`, `SchRpcDelete` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/) |

### SAM - user/group enumeration

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-SAMR]** | Security Account Manager (SAM) Remote Protocol | `SamrEnumerateUsersInDomain`, `SamrQueryInformationUser`, `SamrChangePasswordUser` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/) |

Key sections:
- **§ 2.2.10** - Supplemental credentials structures
- **§ 2.2.11.1.1** - Password derivation
- **§ 3.1.1.8.11.5** - `Primary:CLEARTEXT` property

### Directory Replication Service - secretsdump (DCSync)

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-DRSR]** | Directory Replication Service (DRS) Remote Protocol | `IDL_DRSGetNCChanges`, `IDL_DRSBind`, `IDL_DRSCrackNames` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/) |

### Remote Registry - secretsdump (SAM/LSA hive)

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-RRP]** | Windows Remote Registry Protocol | `BaseRegOpenKey`, `BaseRegQueryValue`, `BaseRegSaveKey` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/) |

### Server Service - share enumeration

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-SRVS]** | Server Service Remote Protocol | `NetrShareEnum`, `NetrServerGetInfo` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/) |

### Endpoint Mapper - service discovery

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-RPCE]** + **[C706] Appendix E** | RPC Endpoint Mapper | `ept_map`, `ept_lookup` | [MS-RPCE](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) / [C706](https://pubs.opengroup.org/onlinepubs/9629399/) |

### Workstation Service

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-WKST]** | Workstation Service Remote Protocol | `NetrWkstaGetInfo`, `NetrWkstaUserEnum` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wkst/) |

### Netlogon - domain auth

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-NRPC]** | Netlogon Remote Protocol | `NetrServerAuthenticate3`, `NetrLogonSamLogon` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/) |

### Local Security Authority

| Document | Title | Key methods | Link |
|---|---|---|---|
| **[MS-LSAD]** | Local Security Authority (Domain Policy) Remote Protocol | `LsarOpenPolicy2`, `LsarQueryInformationPolicy` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/) |
| **[MS-LSAT]** | Local Security Authority (Translation Methods) Remote Protocol | `LsarLookupSids`, `LsarLookupNames` | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsat/) |

Key sections in [MS-LSAD]:
- **§ 5.1.2** - Security descriptor handling
- **§ 5.1.3** - Password encryption/derivation

### DCOM / WMI - wmiexec

| Document | Title | Relevance | Link |
|---|---|---|---|
| **[MS-DCOM]** | Distributed Component Object Model (DCOM) Remote Protocol | DCOM runtime, OBJREF, IRemUnknown | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/) |
| **[MS-WMI]** | Windows Management Instrumentation Remote Protocol | WMI query/execute interface | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/) |
| **[MS-WMIO]** | Windows Management Instrumentation Encoding | WMI object encoding (CIM) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/) |
| **[MS-OAUT]** | OLE Automation Protocol | IDispatch, VARIANT, SAFEARRAY | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oaut/) |

---

## Supporting / Cross-Cutting Specifications

### Error codes

| Document | Title | Used by | Link |
|---|---|---|---|
| **[MS-ERREF]** | Windows Error Codes | All shards | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/) |

Key sections:
- **§ 2.1** - HRESULT values (DCOM/RPC)
- **§ 2.3** - NTSTATUS values (SMB, NTLM)
- **§ 2.2** - Win32 error codes (RPC services)

### Windows data types

| Document | Title | Used by | Link |
|---|---|---|---|
| **[MS-DTYP]** | Windows Data Types | DCE/RPC, SMB2 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/) |

Key types: `FILETIME`, `GUID`, `SID`, `ACL`, `SECURITY_DESCRIPTOR`,
`RPC_UNICODE_STRING`, `LARGE_INTEGER`

### File system

| Document | Title | Used by | Link |
|---|---|---|---|
| **[MS-FSCC]** | File System Control Codes | SMB2 (file attributes, FS info classes) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/) |

### Local parsing (secretsdump support)

| Module | Specification | Purpose | Link |
|---|---|---|---|
| Registry hive parser | (no public spec - reverse-engineered format) | SAM/SECURITY/SYSTEM hive parsing | - |
| ESE database parser | (no public spec - Extensible Storage Engine) | NTDS.dit extraction | - |
| DPAPI | **[MS-BKRP]** (Backup Key Remote Protocol) | LSA secret decryption | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-bkrp/) |

---

## Complete Specification Index

### IETF RFCs

| RFC | Title | Shards | Link |
|---|---|---|---|
| RFC 1001 | NetBIOS Service on TCP/UDP: Concepts | crystal-smb2 | [View](https://www.rfc-editor.org/rfc/rfc1001) |
| RFC 1002 | NetBIOS Service on TCP/UDP: Detailed Specs | crystal-smb2 | [View](https://www.rfc-editor.org/rfc/rfc1002) |
| RFC 1321 | The MD5 Message-Digest Algorithm | crystal-ntlm | [View](https://www.rfc-editor.org/rfc/rfc1321) |
| RFC 1964 | Kerberos V5 GSS-API Mechanism | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc1964) |
| RFC 2104 | HMAC: Keyed-Hashing for Message Authentication | crystal-ntlm, crystal-smb2 | [View](https://www.rfc-editor.org/rfc/rfc2104) |
| RFC 2743 | GSS-API Version 2 Update 1 | crystal-spnego, crystal-dcerpc | [View](https://www.rfc-editor.org/rfc/rfc2743) |
| RFC 3961 | Encryption and Checksum Specs for Kerberos 5 | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc3961) |
| RFC 3962 | AES Encryption for Kerberos 5 | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc3962) |
| RFC 4120 | The Kerberos Network Authentication Service (V5) | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc4120) |
| RFC 4121 | Kerberos V5 GSS-API Mechanism: Version 2 | crystal-krb5, crystal-spnego | [View](https://www.rfc-editor.org/rfc/rfc4121) |
| RFC 4178 | SPNEGO | crystal-spnego | [View](https://www.rfc-editor.org/rfc/rfc4178) |
| RFC 4493 | The AES-CMAC Algorithm | crystal-krb5, crystal-smb2 | [View](https://www.rfc-editor.org/rfc/rfc4493) |
| RFC 4556 | PKINIT for Kerberos | crystal-krb5 (future) | [View](https://www.rfc-editor.org/rfc/rfc4556) |
| RFC 4615 | The AES-CMAC-PRF-128 Algorithm | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc4615) |
| RFC 4757 | RC4-HMAC Kerberos Encryption Type | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc4757) |
| RFC 6113 | FAST Negotiation for Kerberos | crystal-krb5 | [View](https://www.rfc-editor.org/rfc/rfc6113) |

### Microsoft Protocol Specifications

| Document | Title | Shards | Link |
|---|---|---|---|
| [MS-NLMP] | NTLM Authentication Protocol | crystal-ntlm | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/) |
| [MS-KILE] | Kerberos Protocol Extensions | crystal-krb5 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/) |
| [MS-PAC] | Privilege Attribute Certificate | crystal-krb5 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/) |
| [MS-SFU] | Kerberos: Service for User / Constrained Delegation | crystal-krb5 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/) |
| [MS-SPNG] | SPNEGO Extension | crystal-spnego | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-spng/) |
| [MS-SMB2] | SMB Protocol Versions 2 and 3 | crystal-smb2 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/) |
| [MS-RPCE] | Remote Procedure Call Protocol Extensions | crystal-dcerpc | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) |
| [MS-DTYP] | Windows Data Types | crystal-dcerpc, crystal-smb2 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/) |
| [MS-ERREF] | Windows Error Codes | All shards | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/) |
| [MS-FSCC] | File System Control Codes | crystal-smb2 | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/) |
| [MS-SCMR] | Service Control Manager Remote Protocol | crystal-dcerpc (psexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/) |
| [MS-TSCH] | Task Scheduler Service Remoting Protocol | crystal-dcerpc (atexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/) |
| [MS-SAMR] | Security Account Manager Remote Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-samr/) |
| [MS-DRSR] | Directory Replication Service Remote Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/) |
| [MS-RRP] | Windows Remote Registry Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/) |
| [MS-SRVS] | Server Service Remote Protocol | crystal-dcerpc (smbclient) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-srvs/) |
| [MS-WKST] | Workstation Service Remote Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wkst/) |
| [MS-NRPC] | Netlogon Remote Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nrpc/) |
| [MS-LSAD] | Local Security Authority (Domain Policy) | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/) |
| [MS-LSAT] | Local Security Authority (Translation) | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsat/) |
| [MS-DCOM] | Distributed COM Remote Protocol | crystal-dcerpc (wmiexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/) |
| [MS-WMI] | WMI Remote Protocol | crystal-dcerpc (wmiexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/) |
| [MS-WMIO] | WMI Encoding | crystal-dcerpc (wmiexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/) |
| [MS-OAUT] | OLE Automation Protocol | crystal-dcerpc (wmiexec) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oaut/) |
| [MS-BKRP] | Backup Key Remote Protocol | crystal-dcerpc (secretsdump) | [View](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-bkrp/) |

### Other Standards

| Document | Title | Shards | Link |
|---|---|---|---|
| [C706] | DCE 1.1: Remote Procedure Call (Open Group) | crystal-dcerpc | [View](https://pubs.opengroup.org/onlinepubs/9629399/) |
| NIST SP 800-108 | KDF Using Pseudorandom Functions | crystal-smb2 | [View](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final) |
| NIST SP 800-38C | AES-CCM Mode | crystal-smb2 | [View](https://csrc.nist.gov/pubs/sp/800/38/c/final) |
| NIST SP 800-38D | AES-GCM Mode | crystal-smb2 | [View](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| FIPS 180-4 | Secure Hash Standard (SHA) | crystal-smb2, crystal-krb5 | [View](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) |
| FIPS 46-3 | Data Encryption Standard (DES) | crystal-ntlm | [View](https://csrc.nist.gov/pubs/fips/46-3/final) |
| ITU-T X.680 | ASN.1: Basic Notation | crystal-structure | - |
| ITU-T X.690 | ASN.1: BER/DER Encoding Rules | crystal-structure | - |
| RFC 4511 | LDAP Protocol (ASN.1 definitions) | crystal-structure (future: crystal-ldap) | [View](https://www.rfc-editor.org/rfc/rfc4511) |
