# DESTA — Deterministic Edge-State and Hardware Telemetry Attestations

[![DESTA Conformance & Gas CI](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml/badge.svg)](https://github.com/j01strick-web/desta-erc/actions/workflows/ci.yml)
[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](LICENSE)
[![Solidity 0.8.31](https://img.shields.io/badge/Solidity-0.8.31%20(osaka)-363636.svg)](foundry.toml)

Clean-room reference implementation, `IDESTA` ERC draft specification, Foundry post-Fusaka (`EIP-7951` `0x100` `P256VERIFY`) conformance/benchmark suite, and deterministic 30,000-epoch Gilbert-Elliott channel simulator accompanying:

> **James Wesley Strickland**, *"DESTA: Deterministic Edge-State and Hardware Telemetry Attestations with Gap-Evident Continuity on EVM"* (ORCID `0009-0009-0867-3043`).

All contracts, interfaces, tests, documentation, and benchmark scripts are dedicated to the public domain under **CC0-1.0** to support open ERC standardization.

---

## Architecture Highlights

- **Curve-Agile Verification (`_verifySig`):** Native dispatch over `0x01` (`secp256k1` `ecrecover`), `0x02` (`secp256r1` via post-Fusaka `EIP-7951` precompile `0x100` with optional `SHA-256` FIPS/WebAuthn wrapper), and `0x03` (`ERC-1271` gas-capped `STATICCALL` smart gateways), all bound to a canonical `EIP-712` typed-data envelope with strict low-$s$ canonicalization.
- **$O(1)$ Packed Continuity Storage:** One mutable 256-bit word per device (`[head96 | epoch64 | cumulativeGaps64 | cfg32]`) enforcing strict epoch monotonicity ($e = e_{\text{prev}} + 1$), rolling hash-chain linkage, and cumulative unattested gap accounting with zero historical state bloat.
- **Gap-Evident Selective-Omission Defense:** Domain-separated positional Merkle trees (`0x00` salted telemetry leaf, `0x01` internal node, `0x02` gap sentinel) paired with hardware-signed MSB-first presence bitmasks $\mathbf{B}_e$ preserve post-brownout liveness while making every omitted reading cryptographically explicit.
- **Branchless 256-Bit SWAR Fraud Proofs:** Permissionless `challengeEquivocation` and `challengeBitmaskFraud` (using a branchless 16-bit-lane 256-bit SWAR assembly popcount kernel that cuts $N=2048$ popcount fraud gas by **6.09x**, from `348,179` to **`57,127` L1 gas**) with automatic forward slashing propagation across rotated descendants.
- **Agnostic DA & Rotation-Safe EAS Bridge:** Supports Commitment-Only (`0x00`), Inline `calldata` (`0x01`), External `CIDv1` (`0x02`), and pre-/late-bound `EIP-4844` Blobs (`0x03`), plus `DESTAEASResolver.sol` with 16-hop predecessor checkpoint inheritance (`_resolveCheckpoint`).

---

## Live Cold-Storage Post-Fusaka (`osaka`) L1 Gas Benchmarks

Measured via `forge test --match-contract DESTABench -vv` (`solc 0.8.31`, `evm_version = "osaka"`, `via_ir = true`, `10,000` optimizer runs, 100% cold EIP-2929 storage, full `21,000` base + `EIP-2028`/`EIP-7623` calldata accounting):

| Operation (`IDESTA` / `DESTAEASResolver`) | Cold L1 Tx Gas | Exec Part | Calldata (B) | Amortized ($N{=}2048$) |
|---|---:|---:|---:|---:|
| `registerDevice` (`0x02 secp256r1`) | `117,428` | `94,060` | `292` | — |
| `anchorEpoch` (`0x01 secp256k1`, DA `0x02`) | `44,052` | `17,784` | `516` | `21.51` gas/sample |
| **`anchorEpoch` (`0x02 secp256r1`, `EIP-7951`)** | **`49,949`** | `23,809` | `484` | **`24.39` gas/sample** |
| `anchorEpoch` (`0x02 secp256r1 + SHA-256`) | `50,333` | `24,193` | `484` | `24.58` gas/sample |
| `anchorEpoch` (`0x02 secp256r1`, `EIP-4844` blob) | `49,824` | `23,916` | `516` | `24.33` gas/sample |
| `anchorEpoch` (`0x03 ERC-1271` 2-of-3) | `52,320` | `25,040` | `580` | `25.55` gas/sample |
| `anchorEpochBatch` ($m=16$, `0x02 secp256r1`) | `332,021` (`20,751`/ep) | `236,605` | `7,396` | `10.13` gas/sample |
| **`anchorEpochBatch` ($m=64$, `0x02 secp256r1`)** | **`1,232,161`** (`19,252`/ep) | `917,853` | `28,900` | **`9.40` gas/sample** |
| `anchorEpochBatch` ($m=64$, `0x01 secp256k1`) | `980,658` (`15,322`/ep) | `657,654` | `30,948` | `7.48` gas/sample |
| `challengeEquivocation` ($2\times$ `0x02`) | `62,518` | `32,946` | `772` | — |
| **`challengeBitmaskFraud` (SWAR, $N=2048$)** | **`57,127`** | `26,727` | `868` | **6.09x vs. byte loop** |
| `rotateDeviceKey` (dual-sig `0x02`) | `192,421` | `166,113` | `580` | — |
| `verifySampleInclusion` ($d=11$, internal / L1 tx) | `5,609` / `39,999` | `5,609` | `580` | `EIP-7623` floor on L1 |
| `verifyGapSentinel` ($d=11$, internal / L1 tx) | `5,639` / `38,299` | `5,639` | `548` | `EIP-7623` floor on L1 |
| `DESTAEASResolver.onAttest` (Mode `0x01` sync) | `58,208` | `29,424` | `932` | `+8,259` gas bridge |
| `DESTAEASResolver.onAttest` (Mode `0x02` SLA) | `59,878` | `35,658` | `484` | 16-hop rotation-safe |

**Bytecode footprints:** `DESTA.sol` = `14,043` B (`3,020,535` deploy gas); `DESTAEASResolver.sol` = `4,160` B (`860,893` deploy gas).

---

## Deterministic 30,000-Epoch Gilbert-Elliott Benchmark (`DESTA-BENCH-V1`)

| Regime ($10{,}000$ ep. @ $N{=}2048$) | Total Gaps ($20.48\text{M}$ slots) | Availability | Loss Rate | Brownout Epochs | Max Ep. Gaps | A1 Culling Detected | False Slashes |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Nominal** | `107,198` | `99.48%` | `0.52%` | `0` | `110` | `500 / 500` | `0` |
| **Degraded** | `1,055,497` | `94.85%` | `5.15%` | `50` | `1,782` | `500 / 500` | `0` |
| **Severe** | `4,164,271` | `79.67%` | `20.33%` | `336` | `2,048` | `500 / 500` | `0` |

---

## Repository Structure

```text
desta-erc/
├── docs/
│   └── ERC-DESTA.md              # EIP-1 compliant ERC specification draft
├── src/
│   ├── interfaces/IDESTA.sol     # Minimal ERC interface (structs, errors, events, verifiers)
│   ├── DESTA.sol                 # Reference EVM verifier registry (EIP-7951 + 256-bit SWAR)
│   └── adapters/
│       └── DESTAEASResolver.sol  # Stateful EAS ISchemaResolver bridge (16-hop rotation-safe)
├── test/
│   ├── DESTA.t.sol               # 19 conformance, A1-A4 adversarial, 2,000-run fuzz & worked-case tests
│   └── DESTABench.t.sol          # 15 isolated cold-storage L1 gas benchmarks
├── scripts/
│   └── bench_sim.py              # Deterministic 30,000-epoch Gilbert-Elliott & DA scaling simulator
├── foundry.toml                  # solc 0.8.31, evm_version="osaka", via_ir=true, fuzz seed 0x4445535441
└── .github/workflows/ci.yml      # Automated Foundry + Python reproducibility CI
```

---

## Reproducing All Results Locally

```bash
# 1. Run full 34-test Foundry conformance, adversarial & 2,000-run fuzz suite
forge test --gas-report

# 2. Run isolated cold-storage per-mode L1 benchmarks (Table III)
forge test --match-contract DESTABench -vv

# 3. Extract the canonical N=4 (B=0xB0) cold-chain excursion test vector
forge test --match-test test_WorkedCase_ColdChainExcursionCulling_N4 -vv

# 4. Run the deterministic 30,000-epoch Gilbert-Elliott & DA scaling benchmark (Table IV & Fig. 3)
python3 scripts/bench_sim.py
```

## Canonical Cold-Chain Test Vector (`N=4`, `B=0xB0`, Gap at `j=2`)

| Field | Canonical `Keccak256` Digest |
|---|---|
| `deviceId` | `0x933c65516e9d9bbe4066588b9a7cfdf870f7d766b0cfbe6721e329e896a7ae3e` |
| `merkleRoot` ($R_1$) | `0xe88489b12b5e3157d5a7519fccf57a5fe831f85fd2e48b037406b07d3f07161c` |
| `bitmaskHash` | `0x7309e659d3b54b90dd276da6f341ea74b95ec755e381715e7140b0cef2f8d99f` |
| `stateHead` ($h_1$) | `0x2371e264e19dec7eed9c931bbd56a21839cde738730c14db606a577fe1e24489` |
| `EIP-712` digest ($\zeta_1$) | `0x3e8396f57d79bacb8fd116bfd33fc7f8cb1c9ef485864d34d7b9533c14fd508a` |
