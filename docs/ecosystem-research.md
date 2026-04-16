# Ecosystem Research
Research performed: 2026-04-12

## bindata (spider-gazelle/bindata)

- **Version reviewed:** 2.1.1 @ c0e4a54
- **Crystal version constraint in shard.yml:** `>= 1.0.0`
- **Last commit:** 2025-10-21 ("fix: provide a default to_s")
- **Compiler warnings under Crystal 1.19.1:** none - clean build, zero warnings
- **SecurityBuffer pattern:** needs wrapper (see below)
- **Recommendation:** not used (build crystal-structure from scratch)
- **Gaps requiring workarounds:**
  - SecurityBuffer offset resolution: manual `Bytes#[offset, length]` slicing required (see detailed analysis)
  - Bitfield endianness: big-endian bit packing only - verify against NTLM flag layout

### Field Type Support (confirmed working)

| Feature | Supported | Notes |
|---------|-----------|-------|
| `uint8/16/32/64` with endian control | YES | Per-field override via `endian:` param |
| `bytes` with runtime-computed length | YES | `length: -> { expr }` - lambda required |
| Nested BinData subclasses (`group`) | YES | `parent` accessor for referencing enclosing fields |
| Bit fields | YES | `bit_field do ... end`, 1-128 bits, must align to byte boundary |
| `onlyif` conditional fields | YES | All field types including groups and remaining_bytes |
| `verify` procs | YES | Both read and write time; raises typed exceptions |
| ASN.1 BER | YES | Full BER: tag classes, OID, Integer (two's complement), Sequence/Set children |
| String encoding (UTF-16LE) | YES | `encoding: "UTF-16LE"` param on string fields |
| Arrays (fixed and variable) | YES | `length:` for fixed, `read_next:` for variable |
| Callbacks | YES | `before_serialize` / `after_deserialize` hooks |
| Enum fields | YES | Custom-width enum parsing |
| Inheritance | YES | Parent fields propagated to child classes |

### SecurityBuffer Pattern - Detailed Assessment

NTLM messages use a `SecurityBuffer` pattern: `{length: UInt16, max_length: UInt16,
offset: UInt32}` where `offset` is an absolute byte position within the serialized
message, pointing into a payload region at the end of the fixed header.

**bindata cannot express this natively.** The DSL is sequential and stream-based.
Fields are read/written in declaration order via `IO`. There is no "seek to offset X"
mechanism, no absolute position control, no back-reference to earlier buffer positions.

**spider-gazelle/ntlm solved this** with a manual pattern:
1. Declare SecurityBuffer as a `group` with `length`, `allocated`, `offset` fields
2. Declare `remaining_bytes :buffer` to capture the entire payload blob
3. Implement getter methods that compute `start = offset - buffer_start` and slice
4. Implement `update_buffer()` that reconstructs the payload and recalculates offsets

This pattern works but is entirely manual - bindata provides no help beyond capturing
the raw bytes. The wrapper pattern must be implemented in crystal-ntlm and documented
for reuse by crystal-smb2 and crystal-dcerpc.

**Comparison with impacket/structure.py:** impacket's `Structure` class has `_PTR` and
`_SIZE` field type suffixes that automatically resolve offset-based indirection. bindata
has no equivalent - the gap is real but manageable with explicit helper methods.

### Maintenance Assessment

Active maintenance - last commit Oct 2025. Crystal 1.16 formatting applied. CI runs.
String encoding support added relatively recently. No concerning staleness issues.
The `>= 1.0.0` Crystal constraint is permissive and currently compatible with 1.19.1.

---

## spider-gazelle/ntlm

- **Version reviewed:** 1.0.1 @ 7f7f924
- **bindata pin:** unpinned (tracks default branch)
- **Crystal version constraint:** `>= 0.36.1`
- **Last commit:** 2021-05-25 ("chore(CI): migrate to github actions")
- **Recommendation:** reference only

### Message Structures

| Structure | Status | Notes |
|-----------|--------|-------|
| `NEGOTIATE_MESSAGE` (Type 1) | Present | All fields per MS-NLMP 2.2.1.1 |
| `CHALLENGE_MESSAGE` (Type 2) | Present | All fields per MS-NLMP 2.2.1.2 |
| `AUTHENTICATE_MESSAGE` (Type 3) | Present | All fields - but MIC condition is wrong |
| `NegotiateFlags` | Present | Split into FlagsLow/FlagsHigh enums; complete |
| `VERSION` structure | Present | Correct per MS-NLMP 2.2.2.10 |
| `AvPair` / target info | Present | 10 MsvAv types; EOL-terminated array parsing |
| SecurityBuffer handling | Present | Manual offset resolution pattern (see bindata section) |

### Crypto Coverage

| Function | Status | MS-NLMP Section | Impacket Equivalent |
|----------|--------|-----------------|---------------------|
| NT hash (MD4/UTF-16LE) | Present | 3.3.1 NTOWF | `compute_nthash()` |
| NTLMv2 hash (HMAC-MD5) | Present | 3.3.1 NTOWFv2 | `NTOWFv2()` |
| LM hash (v1) | Present | 3.3.1 LMOWF | `compute_lmhash()` |
| Session base key (MD4) | Present | 3.3.1 | `generateSessionKeyV1()` |
| DES challenge response | Present | - | `ntlmssp_DES_encrypt()` |
| DES key expansion (7→8 byte) | Present | - | `__expand_DES_key()` |
| NTLMv2 response blob | **MISSING** | 3.3.2 | `computeResponseNTLMv2()` |
| Key exchange (RC4) | **MISSING** | 3.4.1 | `generateEncryptedSessionKey()` |
| KXKEY derivation | **MISSING** | 3.4.5.3 | `KXKEY()` |
| Signing keys (MD5) | **MISSING** | 3.4.5.1 | `SIGNKEY()` |
| Sealing keys (MD5) | **MISSING** | 3.4.5.2 | `SEALKEY()` |
| MAC / message signing | **MISSING** | 3.4.4 | `MAC()` |
| SIGN function | **MISSING** | 3.4.4.1 | `SIGN()` |
| SEAL function | **MISSING** | 3.4.4.1 | `SEAL()` |
| MIC computation | **MISSING** | 3.4.4.1 | computed inline in `getNTLMSSPType3()` |
| Pass-the-hash | **NOT SUPPORTED** | - | All functions accept `nthash=''` param |

### Critical Issues Found

**Issue 1 - MIC field condition is incorrect**
File: `src/messages/authenticate.cr` lines 63-66

Current condition:
```crystal
onlyif: ->{
  flags_low.negotiate_always_sign? && flags_high.negotiate_key_exchange? &&
  !flags_low.negotiate_sign? && !flags_low.negotiate_seal?
}
```

Per MS-NLMP 3.1.5.1.2, MIC is present when the authentication exchange includes
all three messages and NTLMSSP_NEGOTIATE_SIGN is set. The current condition
requiring absence of sign/seal is backwards - it would exclude the exact scenario
where MIC is most needed (signed/sealed sessions).

**Issue 2 - No full NTLMv2 response blob**
The `ntlm2sr_challenge_response()` function implements only the simplified NTLM2
Session Response (MS-NLMP 3.4.4.2), not the full NTLMv2 response (MS-NLMP 3.3.2).
The full NTLMv2 response requires:
- Response blob: RespType (0x01), HiRespType (0x01), Reserved1-3, TimeStamp,
  ChallengeFromClient, Reserved4, ServerName (AvPairs), Reserved5
- NTProofStr: HMAC-MD5(NTLMv2Hash, ServerChallenge || BlobBytes)
- This is the response type required by all modern Windows DCs

**Issue 3 - No signing, sealing, or key exchange**
Everything in MS-NLMP 3.4 is absent. This means the library can parse messages
but cannot participate in a complete NTLM authentication exchange where the DC
requires message integrity (which modern DCs do by default).

**Issue 4 - No pass-the-hash API**
All public entry points require a plaintext password. No method accepts `nt_hash : Bytes`
directly, which is a core requirement for offensive tooling.

**Issue 5 - NTLMv1 included (out of scope)**
The library implements NTLMv1 functions (`create_nt_hashed_password_v1`,
`create_lm_hashed_password_v1`, `challenge_response`). Per project constitution,
NTLMv1 is explicitly out of scope - deprecated and removed in Windows 11 24H2.

**Issue 6 - Abandoned (4+ years without updates)**
Last commit May 2021. Crystal has moved from 0.36 to 1.19. No CI on modern Crystal.
bindata dependency is unpinned - potential for silent breakage.

### Test Coverage Assessment

Present tests (4 files, ~274 lines):
- Message parsing/serialization for all 3 types (real captured bytes)
- AvPair parsing with EOL terminator
- NT hash, NTLMv2 hash, LM hash, session base key, DES (test vectors)

Missing tests:
- Full NTLMv2 response construction
- MIC computation
- Key exchange / RC4
- Signing/sealing operations
- Pass-the-hash flows
- MS-NLMP Appendix B test vectors (the spec's own validation suite)
- Malformed message handling / error paths

---

## Impacket Reference Scope

- **impacket/ntlm.py:** 1,035 lines - complete NTLMv1/v2 implementation
- **tests/SMB_RPC/test_ntlm.py:** 354 lines - 4 test classes including full
  MS-NLMP Appendix B test vector validation
- **Key functions to port (NTLMv2 only, excluding v1):**
  - `NTOWFv2()` - NTLMv2 hash
  - `computeResponseNTLMv2()` - full response blob construction
  - `KXKEY()` - key exchange key derivation
  - `generateEncryptedSessionKey()` - RC4 session key encryption
  - `SIGNKEY()` - signing key derivation
  - `SEALKEY()` - sealing key derivation
  - `MAC()` - message authentication code
  - `SIGN()` / `SEAL()` - message signing and encryption
  - `getNTLMSSPType1()` - negotiate message construction
  - `getNTLMSSPType3()` - authenticate message construction with MIC
  - `computeResponse()` - top-level response computation dispatcher

All impacket functions accept both `password` and `nthash` parameters.
Pass-the-hash is first-class throughout.

---

## Decision

**bindata: evaluated, not used.**
bindata v2.1.1 compiles cleanly on Crystal 1.19.1, supports the majority of
field types needed, and is actively maintained. It's a solid library for most
use cases. The problem is the SecurityBuffer pattern. NTLM, SMB2, and DCE/RPC
all use offset-based indirection where a length/offset descriptor points to
payload data at an absolute byte position in the serialized message. bindata's
DSL is sequential and stream-based with no mechanism for absolute offset
resolution. Every struct containing a SecurityBuffer would need manual slicing
and offset recalculation entirely outside the DSL, making bindata little more
than field declaration syntax with the hard work happening in handwritten
methods on top.

The secondary concern is maintenance risk. Building a multi-shard project with
a 3-5 year timeline on a foundation owned by a single external maintainer is
hard to justify when the alternative is writing the foundation once and owning
it completely.

crystal-structure is built from scratch as a purpose-built serialization layer
for the NDR wire format, SecurityBuffer offset patterns, ASN.1 DER/BER, and
conformant array types that appear throughout these protocols.

**spider-gazelle/ntlm: reference only, not a dependency.**
The library provides correct message framing and basic crypto primitives but
is missing the full NTLMv2 response blob, all signing/sealing/key-exchange
functions, MIC computation, and pass-the-hash support. That's the majority of
what crystal-ntlm needs. The MIC condition bug and 4+ years without updates
make it unsuitable as a dependency. Used as a reference for:
- SecurityBuffer offset resolution pattern
- AvPair parsing loop structure
- Message field declaration patterns

All crypto, NTLMv2 response blob, signing/sealing, key exchange, MIC, and the
public API are implemented fresh from the MS-NLMP spec, validated against
impacket's test vectors and wire captures.
