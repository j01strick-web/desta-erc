# DESTA — Deterministic Edge-State and Hardware Telemetry Attestations

[![DESTA Conformance & Gas CI](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation, `IDESTA` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY`) conformance and cold-storage benchmark suite, and deterministic 30,000-epoch Gilbert-Elliott + live cryptographic simulator accompanying:

> **James Wesley Strickland**, *"DESTA: Deterministic Edge-State and Hardware Telemetry Attestations with Gap-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, adapters, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture & Security Highlights

- **Curve-Agile Verification (`_verifySig`):** Native dispatch over `0x01` (`secp256k1` `ecrecover`), `0x02` (`secp256r1` via post-Fusaka `EIP-7951` precompile `0x100` with explicit 32-byte returndata guard and optional `SHA-256` FIPS/WebAuthn wrapper), and `0x03` (`ERC-1271` gas-capped `STATICCALL` smart gateways), bound to a canonical 9-field `EIP-712` typed-data envelope with strict low-$s$ canonicalization.
- **$O(1)$ Single-Slot Gap & Excursion Continuity:** One mutable 256-bit word per device (`[head96 (96b) | epoch (40b) | cumulativeGaps (48b) | cumulativeExcursions (40b) | cfg (32b)]`) enforcing strict epoch monotonicity ($e = e_{\text{prev}} + 1$), rolling hash-chain linkage, cumulative missing-slot accounting ($\Gamma_e$), and hardware-attested SLA excursion accounting ($\Xi_e$)—ensuring SLA breaches remain settleable onchain even if offchain DA payloads are private or withheld.
- **Global Key Uniqueness & Mandatory Dual-Signed Rotation:** `_registeredKeys` blocks fresh-salt gap-reset laundering and post-slashing key recycling (`KeyAlreadyRegistered`). `rotateDeviceKey` requires dual cryptographic authorization from **both** the outgoing and incoming keys (`abi.encode(oldSig, newSig)`), eliminating unilateral admin key substitution while preserving `(head96, epoch, cumulativeGaps, cumulativeExcursions)` and $O(1)$ lineage root `rootOf[deviceId]`.
- **Lineage-Wide Slashing, 256-Bit SWAR Fraud Proofs & `IDESTASlashHook`:** Permissionless `challengeEquivocation` (covering both same-key split-view forks and cross-rotation double-signing) and `challengeBitmaskFraud` (branchless 16-bit-lane 256-bit SWAR popcount kernel + positional Merkle tag-mismatch proofs) permanently convict the entire lineage from `rootId` forward and invoke an optional gas-capped `IDESTASlashHook` collateral vault callback strictly once.
- **Lineage-Safe EAS Bridge (`DESTAEASResolver`):** Indexes SLA checkpoints in $O(1)$ by `desta.rootOf(devId)` (no hop-limit cliff across arbitrary rotations), enforces active-tip minting (blocking retired-key double-crediting), gates on both `minAvailBps` and `maxWindowExcursions`, and exposes permissionless `settleFailedWindow` to prevent outage/excursion dilution across subsequent clean epochs.

---

## Trust Boundary Scope

DESTA guarantees gap- and excursion-evident continuity from the **sealing boundary** to the EVM:
- **Discrete External-Digest Secure Element (`ATECC608B`, `OPTIGA Trust M`):** Isolates $sk_{\mathcal{D}}$ against key extraction and untrusted gateway/network tampering ($\mathcal{G}$), assuming an intact board-level sensor $\to$ MCU $\to$ SE path.
- **Board-Level Physical-Access Adversary ($\mathcal{A}_{\text{op}}$):** Requires executing intra-epoch sampling, Merkle-frontier folding, bitmasking, and excursion counting inside a trusted sensing-and-sealing boundary (e.g., an ARM Cortex-M33 TrustZone secure world or physically potted module) with pre-seal local buffering/encryption so an operator cannot observe an incoming excursion and cut power mid-epoch. Hardware silicon provenance at enrollment SHOULD be gated by an X.509 / DAA manufacturer certificate policy wrapper around `registerDevice`.

---

## Live Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks

Measured via `forge test --match-contract DESTABench -vv` (`solc 0.8.31`, `evm_version = "osaka"`, `via_ir = true`, `10,000` optimizer runs, `isolate = true` with 100% cold EIP-2929 storage and exact `EIP-2028`/`EIP-7623` L1 transaction gas):

| Operation (`IDESTA` / `DESTAEASResolver`) | Cold L1 Tx Gas | Exec Part | Calldata (B) | Amortized ($N{=}2048$) |
|---|---:|---:|---:|---:|
| `registerDevice` (`0x02 secp256r1`, unique key) | `162,284` | `138,904` | `292` | — |
| `anchorEpoch` (`0x01 secp256k1`, DA `0x02`) | `44,671` | `18,263` | `548` | `21.81` gas/sample |
| **`anchorEpoch` (`0x02 secp256r1`, `EIP-7951`)** | **`50,580`** | `24,288` | `516` | **`24.70` gas/sample** |
| `anchorEpoch` (`0x02 secp256r1 + SHA-256`) | `50,952` | `24,672` | `516` | `24.88` gas/sample |
| `anchorEpoch` (`0x02 secp256r1`, `EIP-4844` blob) | `50,407` | `24,395` | `548` | `24.61` gas/sample |
| `anchorEpoch` (`0x03 ERC-1271` 2-of-3) | `58,382` | `30,914` | `612` | `28.51` gas/sample |
| `anchorEpochBatch` ($m=16$, `0x02 secp256r1`) | `347,811` (`21,738`/ep) | `250,263` | `7,908` | `10.61` gas/sample |
| **`anchorEpochBatch` ($m=64$, `0x02 secp256r1`)** | **`1,295,890`** (`20,248`/ep) | `972,934` | `30,948` | **`9.89` gas/sample** |
| `anchorEpochBatch` ($m=64$, `0x01 secp256k1`) | `1,043,795` (`16,309`/ep) | `712,959` | `32,996` | `7.96` gas/sample |
| `challengeEquivocation` ($2\times$ `0x02`, lineage) | `68,266` | `39,158` | `836` | — |
| **`challengeBitmaskFraud` (SWAR, $N=2048$)** | **`62,898`** | `32,778` | `900` | **256-bit SWAR kernel** |
| `rotateDeviceKey` (dual-sig `0x02`, `rootOf`) | `239,813` | `213,481` | `580` | — |
| `revokeDevice` (self-signed `0x02`) | `43,291` | `20,271` | `196` | — |
| `verifySampleInclusion` ($d=11$, cold-target int. / L1 tx) | `8,985` / `40,000` | `8,985` | `580` | Incl. 2.6k cold acct; `EIP-7623` L1 floor |
| `verifyGapSentinel` ($d=11$, cold-target int. / L1 tx) | `9,009` / `38,270` | `9,009` | `548` | Incl. 2.6k cold acct; `EIP-7623` L1 floor |
| `DESTAEASResolver.onAttest` Mode `0x01` (resolver-only) | `59,265` | `30,089` | `964` | `+8,685` bridge overhead |
| `DESTAEASResolver.onAttest` Mode `0x02` (resolver-only) | `61,389` | `36,929` | `484` | `O(1)` `rootOf` checkpoint |
| `Full EAS.attest + Resolver` Mode `0x01` (incl. EAS `SSTORE`) | `136,842` | `109,110` | `708` | End-to-end EAS UID write |
| `Full EAS.attest + Resolver` Mode `0x02` (incl. EAS `SSTORE`) | `138,408` | `115,392` | `228` | End-to-end SLA UID write |
| `DESTAEASResolver.settleFailedWindow` | `57,578` | `36,014` | `36` | Permissionless anti-dilution |

**Deployed bytecode footprints:** `DESTA.sol` = `15,088` B (`3,238,862` deploy gas); `DESTAEASResolver.sol` = `6,035` B (`1,233,043` deploy gas).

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
│   ├── DESTA.t.sol               # 20 conformance, A1-A4 regression, 3,000-run fuzz & worked-case tests
│   └── DESTABench.t.sol          # 19 isolated cold-storage L1 benchmarks (incl. full EAS SSTORE vs. resolver-only)
├── scripts/
│   └── bench_sim.py              # 30,000-epoch Gilbert-Elliott + live Keccak-256/P-256 A1/A4 & EIP-7918 DA simulator
├── foundry.toml                  # solc 0.8.31, evm_version="osaka", via_ir=true, fuzz seed 0x4445535441
└── .github/workflows/ci.yml      # Automated Foundry + Python reproducibility CI
```

---

## Reproducing All Results Locally

```bash
# 1. Run full 39-test Foundry conformance, adversarial regression & 3,000-run fuzz suite
forge test --gas-report

# 2. Run isolated cold-storage L1 benchmarks (prints exact EIP-2929 + EIP-2028/EIP-7623 L1 tx gas)
forge test --match-contract DESTABench -vv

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
