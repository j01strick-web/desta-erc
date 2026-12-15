---
eip: XXXX
title: Deterministic Edge-State and Hardware Telemetry Attestations (DESTA)
description: Curve-agile, O(1)-storage, gap-evident hardware telemetry commitment registry supporting EIP-7951 secp256r1, secp256k1, and ERC-1271.
author: James Wesley Strickland (@j01strick-web)
discussions-to: https://ethereum-magicians.org/
status: Draft
type: Standards Track
category: ERC
created: 2026-12-15
requires: 712, 1271, 4844, 7951
---

## Abstract

This ERC defines `IDESTA`, a minimal stateful commitment interface for authenticating high-frequency physical telemetry and edge-device state transitions on EVM chains. `IDESTA` unifies verification across `secp256k1` (`0x01`), NIST P-256 / `secp256r1` via `EIP-7951` precompile `0x100` (`0x02`), and `ERC-1271` smart-contract gateways (`0x03`) under a single `EIP-712` typed-data envelope. Each registered device occupies one mutable 256-bit packed continuity slot (`head96 | epoch64 | cumulativeGaps64 | cfg32`) that enforces strict epoch monotonicity, rolling hash-chain linkage, and hardware-signed presence/gap bitmask accounting—preventing selective packet culling by untrusted operators while preserving liveness across WAN partitions and power brownouts.

## Motivation

DePIN networks, tokenized RWA monitors, and cyber-physical SLA contracts require non-repudiable physical telemetry from sub-watt edge hardware hosted by potentially Byzantine site operators. Two barriers hinder direct hardware-to-EVM settlement today:

1. **Curve Mismatch:** Industrial secure elements (ATECC608B, OPTIGA Trust M, EdgeLock SE050) and TPM 2.0 modules standardize on NIST P-256 (`secp256r1`), which became affordable on Ethereum L1 only after Fusaka activated `EIP-7951` (`0x100`, `6,900` gas).
2. **Selective-Omission Vulnerability:** Stateless attestation schemas (including generic schema registries and stateless signature verifiers such as `ERC-7913`) validate signatures in isolation and cannot distinguish malicious operator packet culling from benign wireless burst loss, whereas naive per-sample nonces deadlock on power brownouts and bloat storage.

`IDESTA` standardizes an $O(1)$-storage, gap-evident epoch commitment state machine with agnostic data-availability pointers (`calldata`, `CIDv1`, `EIP-4844` blobs), stateless fraud-proof slashing, and gap-preserving key rotation.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### 1. Device Identity and Genesis Anchor

Each device MUST be registered with signature scheme `alg` (`0x01` = `secp256k1`, `0x02` = `secp256r1`, `0x03` = `ERC-1271`), window exponent `log2Window` ($d \in [0, 16]$, capacity $N = 2^d$), optional `rehashSha256` flag (for FIPS/WebAuthn P-256 hardware), encoded public key `pkEncoded`, 32-byte `salt`, and `admin` address:

- `alg == 0x01`: `pkEncoded` MUST be 20 bytes encoding a non-zero Ethereum address.
- `alg == 0x02`: `pkEncoded` MUST be 64 bytes `(qx || qy)` satisfying $0 \le q_x, q_y < p_r$, $(q_x, q_y) \neq (0, 0)$, and $q_y^2 \equiv q_x^3 - 3q_x + b_r \pmod{p_r}$.
- `alg == 0x03`: `pkEncoded` MUST be 20 bytes encoding a contract address with `code.length > 0`.

The registry MUST derive the deterministic device identifier and genesis chain anchor as:

```text
deviceId = keccak256("DESTA_DEV_V1" || uint256(block.chainid) || address(this) || uint8(alg) || keccak256(pkEncoded) || salt)
h_0      = keccak256("DESTA_V1"     || uint256(block.chainid) || address(this) || deviceId)
```

### 2. Packed $O(1)$ Continuity State

Each registered `deviceId` MUST maintain a single mutable 256-bit state word packed MSB-to-LSB:

| Bits | Width | Field | Semantics |
|---|---:|---|---|
| `255..160` | 96 | `head96` | `bytes12(h_e)` (most-significant 96 bits of rolling chain head) |
| `159..96` | 64 | `epoch` | Latest anchored strictly monotonic epoch counter (`0` at genesis) |
| `95..32` | 64 | `cumulativeGaps` | Cumulative count of unattested sample slots across `[1..epoch]` |
| `31..0` | 32 | `cfg` | `[0]=rehashSha256`, `[1]=active`, `[2]=rotated`, `[3]=slashed`, `[8..12]=log2Window`, `[16..23]=alg` |

### 3. Positional Domain-Separated Merkle Tree and Bitmask

For epoch $e \ge 1$ and slot $j \in [0, N)$, the presence bitmask `B_e` MUST be serialized in `ceil(N / 8)` bytes MSB-first (slot `j` at byte `j >> 3`, bit `7 - (j & 7)`), with any unused trailing bits for $N < 8$ strictly zero. Leaves and internal nodes MUST use single-byte domain tags:

- Present leaf (`B_e[j] == 1`): `keccak256(0x00 || uint64(e) || uint16(j) || bytes16(salt) || bytes32(sampleHash))`
- Gap sentinel (`B_e[j] == 0`): `keccak256(0x02 || uint64(e) || uint16(j) || uint8(reasonCode))`
- Internal node: `keccak256(0x01 || left || right)` folded strictly by bit `(j >> level) & 1`

The rolling state-hash chain advances as:

```text
h_e = keccak256(h_{e-1} || uint64(e) || merkleRoot || bitmaskHash)
```

### 4. Canonical `EIP-712` Envelope and Signature Verification

The `EIP-712` domain MUST use `name = "DESTA"`, `version = "1"`, `chainId = block.chainid`, and `verifyingContract = address(this)`. The canonical primary typehashes are:

```text
EpochAttestation(bytes32 deviceId,uint64 epoch,bytes32 stateHead,bytes32 merkleRoot,bytes32 bitmaskHash,uint32 gapCount,uint8 daMode,bytes32 daCommitment)
KeyRotation(bytes32 oldDeviceId,bytes32 newDeviceId,uint64 rotationEpoch)
DeviceRevocation(bytes32 deviceId,uint8 reasonCode,uint64 finalEpoch)
```

Implementations MUST enforce canonical low-$s$ bounds ($0 < s \le \lfloor n/2 \rfloor$) for both `0x01` and `0x02`, MUST check `callOk && returndatasize() == 32 && returnWord == 1` on `STATICCALL` to `0x100`, and MUST apply a bounded `STATICCALL` gas cap (RECOMMENDED: `100,000` gas) for `0x03`.

### 5. Data-Availability Modes (`daMode`)

- `0x00` (None): `daCommitment == 0` and `daAux.length == 0`.
- `0x01` (Calldata): `keccak256(daAux) == daCommitment`.
- `0x02` (CIDv1): `daCommitment != 0` and `daAux.length == 0`.
- `0x03` (EIP-4844 Blob): `daAux` is 1 byte (`blobIdx`) or 5 bytes (`blobIdx || uint32(blobOffset)`). `vB = blobhash(blobIdx)` MUST be non-zero; if `daCommitment != 0`, `vB == daCommitment` MUST hold (pre-bound); if `daCommitment == 0` (late-bound), `vB` is emitted as `resolvedDaPtr` in `EpochAnchored`.

### 6. Fraud Challenges, Gap-Preserving Rotation, and Revocation

- `challengeEquivocation`: MUST slash `deviceId` (and propagate forward along rotated successors) if two valid signatures exist for the same `(deviceId, epoch)` with distinct `EpochAttestation` struct hashes (`xiA != xiB`). Re-signing an identical struct hash MUST NOT slash.
- `challengeBitmaskFraud`: Given a valid signed attestation and bitmask preimage matching `bitmaskHash`, MUST slash if `leafData.length == 0` and either popcount contradicts `gapCount` or trailing padding ($N < 8$) is non-zero (`fraudType = 0x02`), OR if `leafData` (`48` B present opening or `1` B gap reason) proves a Merkle leaf tag contradicting `B_e[slotIdx]` (`fraudType = 0x03`).
- `rotateDeviceKey`: MUST copy `(head96, epoch, cumulativeGaps)` verbatim to `newDeviceId`, set `rotated = 1` and `active = 0` on `oldDeviceId`, record `predecessorOf[newDeviceId] = oldDeviceId`, and keep `oldDeviceId` challengeable for prior epochs.
- `revokeDevice`: MUST monotonically clear `active` without erasing `(head96, epoch, cumulativeGaps)`. Once inactive, a `deviceId` MUST NOT be reactivated.

### 7. Solidity Interface (`IDESTA`)

See [`src/interfaces/IDESTA.sol`](../src/interfaces/IDESTA.sol).

## Rationale

- **96-bit onchain chain head (`head96`) with 256-bit calldata witness:** Packs all mutable device state into one 256-bit word (`5,000` gas steady-state cold `SLOAD` + warm `SSTORE`) while preserving $\Omega(2^{96})$ targeted second-preimage resistance because `head96` is committed onchain before the next epoch is queried.
- **Late-bound `EIP-4844` attachment:** Avoids KZG computation on sub-watt MCUs and enables multi-device blob multiplexing while preserving end-to-end data integrity via hardware-signed `merkleRoot` and `bitmaskHash`.
- **Branchless 256-bit SWAR popcount:** Prevents gas griefing in `challengeBitmaskFraud` at $N=2048$ (`57,127` L1 gas vs. `348,179` gas for naive byte-wise loops).

## Backwards Compatibility

`IDESTA` introduces a new standalone registry interface with no modifications to existing ERC standards. Chains without `EIP-7951` or `RIP-7212` MAY substitute an audited Solidity P-256 verifier inside `_verifySig` while preserving identical ABIs, events, and `EIP-712` digests.

## Reference Implementation

- Core registry: [`src/DESTA.sol`](../src/DESTA.sol) (`14,043` B runtime bytecode, `solc 0.8.31`, `osaka`)
- EAS adapter: [`src/adapters/DESTAEASResolver.sol`](../src/adapters/DESTAEASResolver.sol) (`4,160` B, 16-hop rotation-safe checkpoint inheritance)
- Test & benchmark suite: [`test/DESTA.t.sol`](../test/DESTA.t.sol) and [`test/DESTABench.t.sol`](../test/DESTABench.t.sol) (`34/34` passing tests, `2,000` fuzz runs)

## Security Considerations

- **EIP-7951 silent-failure semantics:** Precompile `0x100` returns `success = 1` with `0` return bytes on invalid signatures; verifiers MUST check `returndatasize() == 32` and `returnWord == 1`.
- **Mode `0x03` (`ERC-1271`) mutability:** Smart gateways whose owners can rotate internally may invalidate historical fraud proofs unless signers are immutable or epoch-snapshotted.
- **Analog front-end boundary:** Cryptographic attestation begins at the secure-element boundary; physical sensor spoofing prior to ADC conversion requires physical tamper enclosures or spatial cross-correlation.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE).
