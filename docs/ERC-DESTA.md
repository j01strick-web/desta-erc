---
eip: XXXX
title: Deterministic Edge-State and Hardware Telemetry Attestations (DESTA)
description: Curve-agile, O(1)-storage, gap- and excursion-evident telemetry commitment registry supporting EIP-7951 secp256r1, secp256k1, and ERC-1271.
author: James Wesley Strickland (@j01strick-web)
discussions-to: https://ethereum-magicians.org/
status: Draft
type: Standards Track
category: ERC
created: 2026-12-15
requires: 712, 1271, 4844, 7951
---

## Abstract

This ERC defines `IDESTA`, a minimal stateful commitment interface for authenticating high-frequency physical telemetry and edge-device state transitions on EVM chains. `IDESTA` unifies verification across `secp256k1` (`0x01`), NIST P-256 / `secp256r1` via `EIP-7951` precompile `0x100` (`0x02`), and `ERC-1271` smart-contract gateways (`0x03`) under a canonical `EIP-712` typed-data envelope. Each registered device occupies one mutable 256-bit packed continuity word (`head96 | epoch40 | cumulativeGaps48 | cumulativeExcursions40 | cfg32`) enforcing strict epoch monotonicity, rolling hash-chain linkage, global key uniqueness, and hardware-signed presence/gap and SLA-excursion accounting—preventing selective packet culling by untrusted gateways while preserving liveness across WAN partitions and power brownouts.

## Motivation

DePIN networks, tokenized RWA covenant monitors, and cyber-physical SLA contracts settle economic payouts from physical sensor streams hosted by potentially Byzantine site operators. Two structural barriers hinder direct edge-to-EVM settlement:

1. **Curve Mismatch:** Fixed-function industrial secure elements (`ATECC608B`, `OPTIGA Trust M`), TPM 2.0 attestation keys, and FIPS/PKCS#11 HSM enclaves standardize on NIST P-256 (`secp256r1`), which became native on Ethereum L1 with Fusaka's `EIP-7951` (`0x100`, `6,900` gas). (WebAuthn/FIDO2 authenticators wrap challenges in `authenticatorData || SHA256(clientDataJSON)` and therefore integrate via Mode `0x03` `ERC-1271` wrappers rather than raw Mode `0x02`.)
2. **Selective-Omission & Payload-Withholding Vulnerability:** Stateless attestation schemas (including generic schema registries and stateless signature verifiers such as `ERC-7913`) validate signatures in isolation and cannot distinguish malicious operator packet dropping from wireless burst loss, whereas naive per-sample nonces deadlock on brownout resets and bloat EVM state.

`IDESTA` standardizes an $O(1)$-storage, gap- and excursion-evident epoch state machine with agnostic data-availability commitments (`calldata`, `CIDv1`, `EIP-4844` blobs), mandatory dual-signed key rotation, $O(1)$ lineage-root tracking, and composable collateral slashing via `IDESTASlashHook`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### 1. Device Identity, Key Uniqueness, and Genesis Anchor

Each device MUST be registered with signature scheme `alg` (`0x01` = `secp256k1`, `0x02` = `secp256r1`, `0x03` = `ERC-1271`), window exponent `log2Window` ($d \in [0, 16]$, capacity $N = 2^d$), optional `rehashSha256` flag (`alg == 0x02` only), encoded public key `pkEncoded`, 32-byte `salt`, and `admin` address (an EOA or `IDESTASlashHook` staking vault):

- `alg == 0x01`: `pkEncoded` MUST be 20 bytes encoding a non-zero Ethereum address.
- `alg == 0x02`: `pkEncoded` MUST be 64 bytes `(qx || qy)` satisfying $0 \le q_x, q_y < p_r$, $(q_x, q_y) \neq (0, 0)$, and $q_y^2 \equiv q_x^3 - 3q_x + b_r \pmod{p_r}$.
- `alg == 0x03`: `pkEncoded` MUST be 20 bytes encoding a contract address with `code.length > 0`.

To prevent fresh-salt gap resets or post-slashing key recycling, registries MUST track `keyHash = keccak256(uint8(alg) || pkEncoded)` across all registrations and rotations and MUST revert with `KeyAlreadyRegistered(keyHash)` if `keyHash` was previously enrolled.

The registry MUST initialize `rootOf[deviceId] = deviceId` and derive `deviceId` and genesis chain anchor `h_0` as:

```text
deviceId = keccak256("DESTA_DEV_V1" || uint256(block.chainid) || address(this) || uint8(alg) || keccak256(pkEncoded) || salt)
h_0      = keccak256("DESTA_V1"     || uint256(block.chainid) || address(this) || deviceId)
```

### 2. Packed $O(1)$ Continuity State

Each registered `deviceId` MUST maintain a single mutable 256-bit state word packed MSB-to-LSB:

| Bits | Width | Field | Semantics |
|---|---:|---|---|
| `255..160` | 96 | `head96` | `bytes12(h_e)` (most-significant 96 bits of rolling chain head) |
| `159..120` | 40 | `epoch` | Latest anchored strictly monotonic epoch counter (`0` at genesis) |
| `119..72` | 48 | `cumulativeGaps` | Cumulative unattested sample slots $\Gamma_e$ across `[1..epoch]` |
| `71..32` | 40 | `cumulativeExcursions` | Cumulative attested SLA excursion slots $\Xi_e$ across `[1..epoch]` |
| `31..0` | 32 | `cfg` | `[0]=rehashSha256`, `[1]=active`, `[2]=rotated`, `[3]=slashed`, `[4..7]=0` (reserved), `[8..12]=log2Window` (immutable across rotations), `[13..15]=0` (reserved), `[16..23]=alg`, `[24..31]=rotDepth` |

### 3. Positional Domain-Separated Merkle Tree, Bitmask, and Chain Transition

For epoch $e \ge 1$ and slot $j \in [0, N)$, presence bitmask `B_e` MUST be serialized in `ceil(N / 8)` bytes MSB-first (slot `j` at byte `j >> 3`, bit `7 - (j & 7)`), with unused trailing bits for $N < 8$ strictly zero. Tree nodes MUST use single-byte domain tags:

- Present leaf (`B_e[j] == 1`): `keccak256(0x00 || uint64(e) || uint16(j) || bytes16(salt) || bytes32(sampleHash))`
- Gap sentinel (`B_e[j] == 0`): `keccak256(0x02 || uint64(e) || uint16(j) || uint8(reasonCode))`
- Internal node: `keccak256(0x01 || left || right)` folded strictly by bit `(j >> level) & 1`

Verifiers MUST enforce `gapCount <= N` and `excursionCount <= N - gapCount`, advancing the rolling state-hash chain as:

```text
h_e = keccak256(h_{e-1} || uint64(e) || merkleRoot || bitmaskHash || uint32(excursionCount))
```

### 4. Canonical `EIP-712` Envelope and Signature Dispatch

The `EIP-712` domain MUST use `name = "DESTA"`, `version = "1"`, `chainId = block.chainid`, and `verifyingContract = address(this)`. The canonical primary typehashes are:

```text
EpochAttestation(bytes32 deviceId,uint64 epoch,bytes32 stateHead,bytes32 merkleRoot,bytes32 bitmaskHash,uint32 gapCount,uint32 excursionCount,uint8 daMode,bytes32 daCommitment)
KeyRotation(bytes32 oldDeviceId,bytes32 newDeviceId,uint64 rotationEpoch)
DeviceRevocation(bytes32 deviceId,uint8 reasonCode,uint64 finalEpoch)
```

Implementations MUST enforce canonical low-$s$ bounds ($0 < s \le \lfloor n/2 \rfloor$) for `0x01` and `0x02`, MUST check `callOk && returndatasize() == 32 && returnWord == 1` on `STATICCALL` to `0x100`, and MUST invoke `0x03` (`ERC-1271`) via a gas-capped (`100,000` gas) `STATICCALL` that copies at most 32 return bytes (preventing return-bomb OOG griefing) and requires exact 32-byte word equality `0x1626ba7e00..00`.

### 5. Data-Availability Modes (`daMode`)

- `0x00` (None): `daCommitment == 0` and `daAux.length == 0`.
- `0x01` (Calldata): `keccak256(daAux) == daCommitment` (synchronous L1 payload availability).
- `0x02` (CIDv1): `daCommitment != 0` and `daAux.length == 0` (offchain content-addressed multihash).
- `0x03` (EIP-4844 Blob): `daAux` is 1 byte (`blobIdx`) or 5 bytes (`blobIdx || uint32(blobOffset)`). `vB = blobhash(blobIdx)` MUST be non-zero and implementations MUST emit `BlobAttached(deviceId, epoch, vB, blobOffset)` for direct log indexing. If `daCommitment != 0`, `vB == daCommitment` MUST hold (pre-bound, permissionless). If `daCommitment == 0` (late-bound), submission MUST be restricted to the lineage's authorized relayer (`relayerOf(deviceId)` or fallback `adminOf(deviceId)`) to prevent mempool blob-substitution front-running, and `vB` is emitted as `resolvedDaPtr`. Late-bound `0x03` still cannot verify raw blob contents inside the EVM against a Byzantine operator; SLA contracts SHOULD gate on hardware-signed `gapCount`/`excursionCount` or watchtower audits within the 18.2-day custody window.

### 6. Lineage Slashing, Dual-Signed Key Rotation, and Revocation

- `challengeEquivocation`: Given two valid signed attestations at the same `epoch >= 1` sharing `rootOf(attA.deviceId) == rootOf(attB.deviceId)`, MUST slash the entire lineage from `rootId` forward if either `attA.deviceId != attB.deviceId` (cross-rotation double-signing) or `xiA != xiB` (same-key split-view fork). Benign same-key re-signing (`idA == idB && xiA == xiB`) MUST NOT slash.
- `challengeBitmaskFraud`: Given a valid signed attestation and bitmask preimage matching `bitmaskHash`, MUST slash the lineage if `leafData.length == 0` and either popcount contradicts `gapCount` or trailing padding ($N < 8$) is non-zero (`fraudType = 0x02`), OR if `leafData` (`48` B present opening or `1` B gap reason) proves a Merkle leaf tag contradicting `B_e[slotIdx]` (`fraudType = 0x03`).
- $O(1)$ Lineage Slashing & `IDESTASlashHook`: Each lineage MUST be slashable at most once in $O(1)$ storage writes by marking `FLAG_SLASHED` (clearing `FLAG_ACTIVE`) on `rootId` and its active tip, recording `slashedBy[rootId] = msg.sender`, and propagating `FLAG_SLASHED` via `getDeviceState()` and `isLineageSlashed()`. When `admin` has deployed code, `_slashLineage` SHOULD invoke `IDESTASlashHook(admin).onDeviceSlashed(...)` under a `150,000`-gas cap and emit `SlashHookFailed(rootId, admin)` if the callback fails; staking vaults MUST support a pull-based fallback reading `isLineageSlashed(rootId)` and `slashedBy(rootId)`.
- `rotateDeviceKey`: MUST require `dualAuthSig = abi.encode(oldSig, newSig)` verified against BOTH the outgoing key and incoming key over `KeyRotation(oldDeviceId, newDeviceId, rotEpoch)` (no unilateral admin bypass), cap lineage depth (`MAX_ROTATIONS = 64`), preserve `log2Window` and copy `(head96, epoch, cumulativeGaps, cumulativeExcursions)` and `rootOf` verbatim to `newDeviceId`, set `rotated = 1` and `active = 0` on `oldDeviceId`, update the active tip, and retain `oldDeviceId` credentials for historical fraud challenges. Note: permanent hardware destruction of $sk_\mathcal{D}$ terminates the lineage and requires fresh enrollment; devices MUST NOT re-sign an already-sealed epoch under an alternate `daMode` (which constitutes slashable equivocation).
- `revokeDevice`: Authorized by `admin` (`selfSig.length == 0`) or hardware signature (`DeviceRevocation`); MUST monotonically clear `active` without erasing accumulated counters.

### 7. Solidity Interface (`IDESTA`)

See [`src/interfaces/IDESTA.sol`](../src/interfaces/IDESTA.sol).

## Rationale

- **Onchain `excursionCount` & `cumulativeExcursions` in 256 bits:** Packing 40-bit epoch (`1.1e12` epochs), 48-bit gap (`2.8e14` slots), and 40-bit excursion counters alongside `head96` and `cfg` inside one EVM word ensures SLA breaches remain visible and settleable onchain even when raw offchain DA payloads (`0x00`, `0x02`, late-bound `0x03`) are withheld.
- **$O(1)$ `rootOf` lineage indexing:** Eliminates fixed-hop predecessor loops in downstream resolvers (`DESTAEASResolver`) and blocks retired-key double-crediting across arbitrary rotation depths.
- **Branchless 256-bit SWAR popcount:** Evaluates 2,048-bit masks in 8 word iterations inside `challengeBitmaskFraud`, preventing bit-loop gas griefing.

## Backwards Compatibility

`IDESTA` introduces a standalone registry interface with no breaking changes to existing ERCs. Networks lacking `EIP-7951` or `RIP-7212` MAY substitute an audited Solidity P-256 verifier inside `_verifySig` while preserving ABI and `EIP-712` compatibility.

## Reference Implementation

- Core registry: [`src/DESTA.sol`](../src/DESTA.sol) (`solc 0.8.31`, `osaka`)
- Lineage-safe EAS adapter: [`src/adapters/DESTAEASResolver.sol`](../src/adapters/DESTAEASResolver.sol)
- Conformance, adversarial & cold-storage benchmark suite: [`test/DESTA.t.sol`](../test/DESTA.t.sol), [`test/DESTABench.t.sol`](../test/DESTABench.t.sol)

## Security Considerations

- **Hardware sealing boundary, NVRAM excursion latch & SE counter limits:** A discrete external-digest secure element (`ATECC608B`, `OPTIGA Trust M`) isolates the private key from an untrusted network gateway, but `Sign(External)` signs whatever 32-byte digest crosses its bus without binding its internal hardware monotonic counter. Defending against a physical board-level adversary therefore requires executing sampling, Merkle-frontier folding, bitmasking, and excursion counting inside a trusted sensing-and-sealing boundary (e.g., ARM Cortex-M33 TrustZone or a physically potted module). Because a physical host can observe environmental breaches externally (e.g., via an auxiliary sensor) and cut board power mid-epoch to downgrade a zero-tolerance excursion into an availability gap, firmware SHOULD persist a sticky NVRAM excursion latch immediately upon threshold breach prior to epoch sealing (or covenants SHOULD treat brownout sentinels `0x01` as fatal).
- **96-bit `head96` truncation boundary:** Against an honest hardware signer, `head96` provides $\Omega(2^{96})$ targeted second-preimage resistance per step ($O(q_H \cdot k \cdot 2^{-96})$ over $k$ epochs). Against a compromised or malicious `0x03` signer choosing epoch-$e$ inputs freely before anchoring, a $2^{48}$ birthday search can splice an unsigned `prevStateHead` matching `head96` without triggering `challengeEquivocation`; offchain auditors SHOULD cross-check full 256-bit `EpochAnchored` `stateHead` continuity.
- **Hardware provenance & enrollment gating:** Permissionless registration proves key possession and uniqueness, not silicon authenticity. Production deployments requiring hardware attestation SHOULD gate `registerDevice` behind a wrapper verifying manufacturer X.509 / DAA certificates (e.g., Microchip/Infineon batch certificates or TPM EK certs).
- **Non-volatile memory wear & oscillator manipulation:** High-rate epoch sealing (`100 Hz`, $N = 2048 \Rightarrow 20.48\text{ s}$/epoch) exceeds fixed-address EEPROM endurance (`~400k` writes $\approx 95$ days) unless backed by wear-leveled ring buffers, FRAM, or TrustZone internal flash counters. Deployments defending against physical clock overclocking MAY bind a recent L1 block hash via `EIP-2935` inside epoch metadata to establish a cryptographic lower bound on sealing time.
- **EIP-7951 silent-failure & Mode `0x03` mutability:** Verifiers MUST enforce `returndatasize() == 32` on `0x100`, and `ERC-1271` gateways requiring historical slashability MUST retain epoch-indexed or immutable signer quorums.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE).
