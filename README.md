# DESTA — Deterministic Edge-State and Hardware Telemetry Attestations

[![DESTA Conformance & Gas CI](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation, `IDESTA` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY`) conformance and cold-storage benchmark suite, and deterministic 30,000-epoch Gilbert-Elliott + live cryptographic simulator accompanying:

> **James Wesley Strickland**, *"DESTA: Deterministic Edge-State and Hardware Telemetry Attestations with Gap-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, adapters, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture & Security Highlights

- **Curve-Agile Verification (`_verifySig`):** Native dispatch over `0x01` (`secp256k1` `ecrecover`), `0x02` (`secp256r1` via post-Fusaka `EIP-7951` precompile `0x100` with explicit 32-byte returndata guard and optional `SHA-256` FIPS/PKCS#11 wrapper), and `0x03` (`ERC-1271` 32-byte-capped return-bomb-safe assembly `STATICCALL` smart gateways, also supporting WebAuthn/FIDO2 adapters), bound to a canonical 9-field `EIP-712` typed-data envelope with strict low-$s$ canonicalization.
- **$O(1)$ Single-Slot Gap & Excursion Continuity:** One mutable 256-bit word per device (`[head96 (96b) | epoch (40b) | cumulativeGaps (48b) | cumulativeExcursions (40b) | cfg (32b)]`) enforcing strict epoch monotonicity ($e = e_{\text{prev}} + 1$), rolling hash-chain linkage, cumulative missing-slot accounting ($\Gamma_e$), and hardware-attested SLA excursion accounting ($\Xi_e$)—ensuring SLA breaches remain settleable onchain even if offchain DA payloads are private or withheld.
- **Global Key Uniqueness & Mandatory Dual-Signed Rotation:** `_registeredKeys` blocks fresh-salt gap-reset laundering and post-slashing key recycling (`KeyAlreadyRegistered`). `rotateDeviceKey` requires dual cryptographic authorization from **both** the outgoing and incoming keys (`abi.encode(oldSig, newSig)`), eliminating unilateral admin key substitution while preserving `(head96, epoch, cumulativeGaps, cumulativeExcursions)` and $O(1)$ lineage root `rootOf[deviceId]`.
- **$O(1)$ Lineage Slashing, 256-Bit SWAR Fraud Proofs & Pull-Safe `IDESTASlashHook`:** Permissionless `challengeEquivocation` (same-key split-view forks and cross-rotation double-signing) and `challengeBitmaskFraud` (branchless 16-bit-lane 256-bit SWAR popcount + positional Merkle tag-mismatch proofs) freeze the entire lineage in $O(1)$ storage writes (`rootId` + `_activeTip[rootId]`), record `slashedBy[rootId]` for pull-fallback collateral claims, emit `SlashHookFailed` if the 150k-gas `IDESTASlashHook` callback fails, and propagate `FLAG_SLASHED` via `getDeviceState` and `isLineageSlashed`.
- **Relayer-Gated Late-Bound `EIP-4844` Blobs:** Pre-bound Mode `0x03` (`daCommitment == vB`) and Modes `0x00`–`0x02` remain 100% permissionless, while late-bound Mode `0x03` (`daCommitment == 0`) restricts submission to `relayerOf(deviceId)` (configurable via `setRelayer`, defaulting to `adminOf(deviceId)`) to prevent mempool blob-substitution front-running, emitting `BlobAttached(deviceId, epoch, vB, blobOffset)` for direct log indexing.
- **Hardened Lineage-Safe EAS Bridge (`DESTAEASResolver`):** Indexes SLA checkpoints in $O(1)$ by `desta.rootOf(devId)`, authorizes `a.attester` (`authorizedAttester` or `adminOf(rootId)`), enforces `minWindowEpochs` on active tips (closing micro-window excursion bypasses), permits terminal settlement of legitimately revoked tips, exempts zero-defect `anchorEpochBatch` catch-up from `maxWindowEpochs`, and exposes permissionless `settleFailedWindow`.

---

## Trust Boundary Scope

DESTA guarantees gap- and excursion-evident continuity from the **sealing boundary** to the EVM:
- **Discrete External-Digest Secure Element (`ATECC608B`, `OPTIGA Trust M`):** Isolates $sk_{\mathcal{D}}$ against key extraction and untrusted gateway/network tampering ($\mathcal{G}$), assuming an intact board-level sensor $\to$ MCU $\to$ SE path (note: `ATECC608B` `Sign(External)` does not bind its internal monotonic counter to arbitrary 32-byte digests).
- **Board-Level Physical-Access Adversary ($\mathcal{A}_{\text{op}}$):** Requires executing intra-epoch sampling, Merkle-frontier folding, bitmasking, and excursion counting inside a trusted sensing-and-sealing boundary (e.g., an ARM Cortex-M33 TrustZone secure world or physically potted module) with pre-seal local buffering/encryption and a **sticky NVRAM excursion latch** written immediately on breach detection (preventing out-of-band physical observation + power-cut excursion-to-gap downgrades). Hardware silicon provenance at enrollment SHOULD be gated by an X.509 / DAA manufacturer certificate policy wrapper around `registerDevice`.

---

## Live Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks

Measured via `forge test --match-contract DESTABench -vv` (`solc 0.8.31`, `evm_version = "osaka"`, `via_ir = true`, `10,000` optimizer runs, `isolate = true` with 100% cold EIP-2929 storage and exact `EIP-2028`/`EIP-7623` L1 transaction gas):

| Operation (`IDESTA` / `DESTAEASResolver`) | Cold L1 Tx Gas | Exec Part | Calldata (B) | Amortized ($N{=}2048$) |
|---|---:|---:|---:|---:|
| `registerDevice` (`0x02 secp256r1`, unique key) | `162,290` | `138,910` | `292` | — |
| `anchorEpoch` (`0x01 secp256k1`, DA `0x02`) | `44,718` | `18,310` | `548` | `21.83` gas/sample |
| **`anchorEpoch` (`0x02 secp256r1`, `EIP-7951`)** | **`50,627`** | `24,335` | `516` | **`24.72` gas/sample** |
| `anchorEpoch` (`0x02 secp256r1 + SHA-256`) | `50,999` | `24,719` | `516` | `24.90` gas/sample |
| `anchorEpoch` (`0x02 secp256r1`, `EIP-4844` late blob) | `59,346` | `33,334` | `548` | `28.98` gas/sample |
| `anchorEpoch` (`0x03 ERC-1271` 2-of-3) | `58,074` | `30,606` | `612` | `28.36` gas/sample |
| `anchorEpochBatch` ($m=16$, `0x02 secp256r1`) | `348,434` (`21,777`/ep) | `250,886` | `7,908` | `10.63` gas/sample |
| **`anchorEpochBatch` ($m=64$, `0x02 secp256r1`)** | **`1,298,289`** (`20,286`/ep) | `975,333` | `30,948` | **`9.91` gas/sample** |
| `anchorEpochBatch` ($m=64$, `0x01 secp256k1`) | `1,046,194` (`16,347`/ep) | `715,358` | `32,996` | `7.98` gas/sample |
| `challengeEquivocation` (depth `0`, $2\times$ `0x02`) | `91,898` | `62,790` | `836` | Pull-safe `_slashedBy` |
| **`challengeEquivocation` (depth `64`, $O(1)$ lineage)** | **`103,014`** | `73,918` | `836` | **True $O(1)$ at max depth** |
| **`challengeBitmaskFraud` (SWAR, $N=2048$)** | **`86,600`** | `56,480` | `900` | **256-bit SWAR + `_slashedBy`** |
| `rotateDeviceKey` (dual-sig `0x02`, `rootOf`) | `262,096` | `235,764` | `580` | — |
| `revokeDevice` (self-signed `0x02`) | `43,338` | `20,318` | `196` | — |
| `verifySampleInclusion` ($d=11$, cold-target int. / L1 tx) | `9,051` / `40,000` | `9,051` | `580` | Incl. 2.6k cold acct; `EIP-7623` L1 floor |
| `verifyGapSentinel` ($d=11$, cold-target int. / L1 tx) | `9,119` / `38,270` | `9,119` | `548` | Incl. 2.6k cold acct; `EIP-7623` L1 floor |
| `DESTAEASResolver.onAttest` Mode `0x01` (resolver-only) | `59,356` | `30,180` | `964` | `+8,729` bridge overhead |
| `DESTAEASResolver.onAttest` Mode `0x02` (resolver-only) | `65,577` | `41,117` | `484` | `rootOf` + `adminOf` + `minWindow` |
| `Full EAS.attest + Resolver` Mode `0x01` (incl. EAS `SSTORE`) | `136,933` | `109,201` | `708` | End-to-end EAS UID write |
| `Full EAS.attest + Resolver` Mode `0x02` (incl. EAS `SSTORE`) | `142,596` | `119,580` | `228` | End-to-end SLA UID write |
| `DESTAEASResolver.settleFailedWindow` | `58,156` | `36,592` | `36` | Permissionless anti-dilution |

**Deployed bytecode footprints:** `DESTA.sol` = `16,374` B (`3,519,520` deploy gas); `DESTAEASResolver.sol` = `7,057` B (`1,403,259` deploy gas).

---

## Repository Structure

```text
desta-erc/
├── docs/
│   └── ERC-DESTA.md              # EIP-1 compliant ERC specification draft
├── src/
│   ├── interfaces/IDESTA.sol     # Minimal ERC interface + IDESTASlashHook callback
│   ├── DESTA.sol                 # Reference EVM verifier registry (EIP-7951 + 256-bit SWAR)
│   └── adapters/
│       └── DESTAEASResolver.sol  # Lineage-safe EAS ISchemaResolver bridge + failed-window settlement
├── test/
│   ├── DESTA.t.sol               # 24 conformance/adversarial/fuzz tests + DESTAInvariantTest (256 runs, 8,192 calls)
│   └── DESTABench.t.sol          # 20 isolated cold-storage L1 benchmarks (incl. depth-64 O(1) slash & full EAS SSTORE)
├── scripts/
│   └── bench_sim.py              # 30,000-epoch Gilbert-Elliott + live Keccak-256/P-256 A1/A4 & EIP-7918 DA simulator
├── foundry.toml                  # solc 0.8.31, evm_version="osaka", via_ir=true, fuzz seed 0x4445535441
└── .github/workflows/ci.yml      # Automated Foundry + Python reproducibility CI
```

---

## Reproducing All Results Locally

```bash
# 1. Run full 45-test Foundry conformance, adversarial, 3,000-run fuzz & 8,192-call stateful invariant suite
forge test --gas-report

# 2. Run isolated cold-storage L1 benchmarks (prints exact EIP-2929 + EIP-2028/EIP-7623 L1 tx gas)
FOUNDRY_ISOLATE=true forge test --match-contract DESTABench -vv

# 3. Verify the canonical N=4 (B_1=0xB0) cold-chain excursion test vector
forge test --match-test test_WorkedCase_ColdChainExcursionCulling_N4 -vv

# 4. Run the 30,000-epoch Gilbert-Elliott + live Keccak-256/P-256 A1/A4 & EIP-7918 DA benchmark
python3 scripts/bench_sim.py --out sim-report.json
```

---

## Canonical Cold-Chain Excursion Test Vector (`N = 4`, `B_1 = 0xB0`)

Instantiated in `test_WorkedCase_ColdChainExcursionCulling_N4` (`PK_R1 = 0x4445535441`, `log2Window = 2`, `salt = "COLDCHAIN-UNIT-01"` on `chainId = 31337` at deterministic deployer nonce `1`):
- **Slot `j = 0`:** `4.10 °C` nominal reading (`B_1[0] = 1`, tag `0x00`)
- **Slot `j = 1`:** RF fade gap (`B_1[1] = 0`, tag `0x02`, `reasonCode = 0x01` $\Rightarrow$ `gapCount = 1`)
- **Slot `j = 2`:** `7.80 °C` SLA breach `> 5.0 °C` (`B_1[2] = 1`, tag `0x00` $\Rightarrow$ `excursionCount = 1`)
- **Slot `j = 3`:** `4.20 °C` nominal reading (`B_1[3] = 1`, tag `0x00`)
- **MSB-first packed bitmask:** `10110000_2 = 0xB0`

| Field | Canonical `Keccak256` Digest |
|---|---|
| `deviceId` ($\mathsf{id}_{\mathcal{D}}$) | `0x29f01063cef83b8a33f1b8e164042cdcc3c9c5d6dff7196278d29c4c698e48d4` |
| `merkleRoot` ($R_1$) | `0xe88489b12b5e3157d5a7519fccf57a5fe831f85fd2e48b037406b07d3f07161c` |
| `bitmaskHash` ($\mathsf{H}(\mathbf{B}_1)$) | `0x7309e659d3b54b90dd276da6f341ea74b95ec755e381715e7140b0cef2f8d99f` |
| `stateHead` ($h_1$) | `0x5eac1355aab05652d3ff48e609939beab6d829b0c0a563331a1ba0df8d87b9f0` |
| `EIP-712` digest ($\zeta_1$) | `0xab9075a5b93d2bf061d82496b97ab5bb43c838e60b4e963258b6fb746171810a` |
