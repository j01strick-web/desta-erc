# DESTA — Deterministic Edge-State and Hardware Telemetry Attestations (`IDESTA`)

[![License: CC0-1.0](https://img.shields.io/badge/License-CC0_1.0-lightgrey.svg)](https://creativecommons.org/publicdomain/zero/1.0/)

Clean-room reference implementation, Ethereum Attestation Service (EAS) stateful resolver bridge, adversarial Foundry test suite, and deterministic 30,000-epoch Gilbert-Elliott channel simulator for **DESTA** (*Deterministic Edge-State and Hardware Telemetry Attestations*).

All specifications, Solidity contracts, and synthetic evaluation artifacts in this repository are dedicated to the public domain under **CC0-1.0**.

---

## Architecture Highlights

- **Single-Word $O(1)$ Continuity Packing:** Stores `[head96 (96b) | epoch (64b) | cumulativeGaps (64b) | cfg (32b)]` in a single 256-bit EVM storage slot per device (`1` cold `SLOAD` + `1` warm `SSTORE` = `5,000` gas per steady-state anchor; amortized to `5,000 / m` across `anchorEpochBatch`).
- **Post-Fusaka Curve Agility:** Centralizes canonical low-$s$ signature verification across `0x01` (`secp256k1` via `ecrecover`), `0x02` (`secp256r1` / NIST P-256 via `EIP-7951` precompile `0x100` with optional `SHA-256` digest pre-hashing), and `0x03` (`ERC-1271` smart gateways with `100,000`-gas `STATICCALL` isolation).
- **Gap-Evident Salted Merkle Streams:** Commits fixed-capacity $N = 2^d$ periodic telemetry windows using domain-separated tags (`0x00` present leaf, `0x01` internal node, `0x02` explicit gap sentinel) and hardware-signed MSB-first presence bitmasks—computed in $O(\log N)$ MCU SRAM.
- **Data-Availability Agnosticism:** Supports Mode `0x00` (offchain/private), Mode `0x01` (inline `calldata`), Mode `0x02` (external `CIDv1` digest), and Mode `0x03` (pre-committed or late-bound `EIP-4844` versioned blob hashes via `BLOBHASH`).
- **Publicly Slashable Accountability:** Stateless `challengeEquivocation` and `challengeBitmaskFraud` fraud proofs convict split-view or bitmask-corrupt signers in $O(1)$ storage reads with zero false positives for honest hardware and automatic slashing propagation across rotated keys.

---

## Repository Layout

```text
desta-erc/
├── .github/workflows/ci.yml          # GitHub Actions CI (Foundry gas report + 30k-epoch simulator)
├── foundry.toml                      # Fusaka (`osaka`) EVM & solc 0.8.31 configuration
├── scripts/bench_sim.py              # Deterministic 30,000-epoch Gilbert-Elliott & DA benchmark
├── src/
│   ├── DESTA.sol                     # Reference O(1) curve-agile verifier registry
│   ├── adapters/DESTAEASResolver.sol # Rotation-safe stateful EAS schema resolver bridge
│   └── interfaces/IDESTA.sol         # Minimal IDESTA ERC interface
└── test/DESTA.t.sol                  # Unit, A1-A4 adversarial, worked vector, fuzz & gas suite
```

---

## Quickstart

### 1. Run the Foundry EVM Test Suite & Gas Report

Requires [Foundry](https://book.getfoundry.sh/getting-started/installation) (`forge` with `osaka` / `EIP-7951` support):

```bash
git init
mkdir -p lib && git clone --depth 1 https://github.com/foundry-rs/forge-std.git lib/forge-std
forge test -vv --gas-report
```

To print the canonical hex digests for the worked cold-chain excursion culling test vector ($N = 4$, bitmask `0xB0`):

```bash
forge test --match-test test_WorkedCase_ColdChainExcursionCulling_N4 -vvv
```

### 2. Run the Deterministic 30,000-Epoch Channel & DA Benchmark

Requires Python 3.10+ and `numpy`:

```bash
python3 -m pip install numpy
python3 scripts/bench_sim.py
```
