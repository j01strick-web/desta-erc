<#
.SYNOPSIS
    Lightweight v1.1.0 sync patch for README.md and scripts/bench_sim.py gas baselines.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\apply-desta-v1.1-sync.ps1
#>
param(
    [string]$RepoPath = "C:\Users\James\Documents\GitHub\desta-erc"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $RepoPath "README.md"))) {
    throw "DESTA repo not found at '$RepoPath'. Pass -RepoPath <path>."
}

$patches = [ordered]@{}

$patches["README.md"] = @(
    @{
        Old = @'
- **Curve-Agile Verification (`_verifySig`):** Native dispatch over `0x01` (`secp256k1` `ecrecover`), `0x02` (`secp256r1` via post-Fusaka `EIP-7951` precompile `0x100` with explicit 32-byte returndata guard and optional `SHA-256` FIPS/WebAuthn wrapper), and `0x03` (`ERC-1271` gas-capped `STATICCALL` smart gateways), bound to a canonical 9-field `EIP-712` typed-data envelope with strict low-$s$ canonicalization.
'@
        New = @'
- **Curve-Agile Verification (`_verifySig`):** Native dispatch over `0x01` (`secp256k1` `ecrecover`), `0x02` (`secp256r1` via post-Fusaka `EIP-7951` precompile `0x100` with explicit 32-byte returndata guard and optional `SHA-256` FIPS/PKCS#11 wrapper), and `0x03` (`ERC-1271` 32-byte-capped return-bomb-safe assembly `STATICCALL` smart gateways, also supporting WebAuthn/FIDO2 adapters), bound to a canonical 9-field `EIP-712` typed-data envelope with strict low-$s$ canonicalization.
'@
    },
    @{
        Old = @'
- **Lineage-Wide Slashing, 256-Bit SWAR Fraud Proofs & `IDESTASlashHook`:** Permissionless `challengeEquivocation` (covering both same-key split-view forks and cross-rotation double-signing) and `challengeBitmaskFraud` (branchless 16-bit-lane 256-bit SWAR popcount kernel + positional Merkle tag-mismatch proofs) permanently convict the entire lineage from `rootId` forward and invoke an optional gas-capped `IDESTASlashHook` collateral vault callback strictly once.
- **Lineage-Safe EAS Bridge (`DESTAEASResolver`):** Indexes SLA checkpoints in $O(1)$ by `desta.rootOf(devId)` (no hop-limit cliff across arbitrary rotations), enforces active-tip minting (blocking retired-key double-crediting), gates on both `minAvailBps` and `maxWindowExcursions`, and exposes permissionless `settleFailedWindow` to prevent outage/excursion dilution across subsequent clean epochs.
'@
        New = @'
- **$O(1)$ Lineage Slashing, 256-Bit SWAR Fraud Proofs & Pull-Safe `IDESTASlashHook`:** Permissionless `challengeEquivocation` (same-key split-view forks and cross-rotation double-signing) and `challengeBitmaskFraud` (branchless 16-bit-lane 256-bit SWAR popcount + positional Merkle tag-mismatch proofs) freeze the entire lineage in $O(1)$ storage writes (`rootId` + `_activeTip[rootId]`), record `slashedBy[rootId]` for pull-fallback collateral claims, emit `SlashHookFailed` if the 150k-gas `IDESTASlashHook` callback fails, and propagate `FLAG_SLASHED` via `getDeviceState` and `isLineageSlashed`.
- **Relayer-Gated Late-Bound `EIP-4844` Blobs:** Pre-bound Mode `0x03` (`daCommitment == vB`) and Modes `0x00`–`0x02` remain 100% permissionless, while late-bound Mode `0x03` (`daCommitment == 0`) restricts submission to `relayerOf(deviceId)` (configurable via `setRelayer`, defaulting to `adminOf(deviceId)`) to prevent mempool blob-substitution front-running, emitting `BlobAttached(deviceId, epoch, vB, blobOffset)` for direct log indexing.
- **Hardened Lineage-Safe EAS Bridge (`DESTAEASResolver`):** Indexes SLA checkpoints in $O(1)$ by `desta.rootOf(devId)`, authorizes `a.attester` (`authorizedAttester` or `adminOf(rootId)`), enforces `minWindowEpochs` on active tips (closing micro-window excursion bypasses), permits terminal settlement of legitimately revoked tips, exempts zero-defect `anchorEpochBatch` catch-up from `maxWindowEpochs`, and exposes permissionless `settleFailedWindow`.
'@
    },
    @{
        Old = @'
- **Discrete External-Digest Secure Element (`ATECC608B`, `OPTIGA Trust M`):** Isolates $sk_{\mathcal{D}}$ against key extraction and untrusted gateway/network tampering ($\mathcal{G}$), assuming an intact board-level sensor $\to$ MCU $\to$ SE path.
- **Board-Level Physical-Access Adversary ($\mathcal{A}_{\text{op}}$):** Requires executing intra-epoch sampling, Merkle-frontier folding, bitmasking, and excursion counting inside a trusted sensing-and-sealing boundary (e.g., an ARM Cortex-M33 TrustZone secure world or physically potted module) with pre-seal local buffering/encryption so an operator cannot observe an incoming excursion and cut power mid-epoch. Hardware silicon provenance at enrollment SHOULD be gated by an X.509 / DAA manufacturer certificate policy wrapper around `registerDevice`.
'@
        New = @'
- **Discrete External-Digest Secure Element (`ATECC608B`, `OPTIGA Trust M`):** Isolates $sk_{\mathcal{D}}$ against key extraction and untrusted gateway/network tampering ($\mathcal{G}$), assuming an intact board-level sensor $\to$ MCU $\to$ SE path (note: `ATECC608B` `Sign(External)` does not bind its internal monotonic counter to arbitrary 32-byte digests).
- **Board-Level Physical-Access Adversary ($\mathcal{A}_{\text{op}}$):** Requires executing intra-epoch sampling, Merkle-frontier folding, bitmasking, and excursion counting inside a trusted sensing-and-sealing boundary (e.g., an ARM Cortex-M33 TrustZone secure world or physically potted module) with pre-seal local buffering/encryption and a **sticky NVRAM excursion latch** written immediately on breach detection (preventing out-of-band physical observation + power-cut excursion-to-gap downgrades). Hardware silicon provenance at enrollment SHOULD be gated by an X.509 / DAA manufacturer certificate policy wrapper around `registerDevice`.
'@
    },
    @{
        Old = @'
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
'@
        New = @'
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
'@
    },
    @{
        Old = @'
├── test/
│   ├── DESTA.t.sol               # 20 conformance, A1-A4 regression, 3,000-run fuzz & worked-case tests
│   └── DESTABench.t.sol          # 19 isolated cold-storage L1 benchmarks (incl. full EAS SSTORE vs. resolver-only)
'@
        New = @'
├── test/
│   ├── DESTA.t.sol               # 24 conformance/adversarial/fuzz tests + DESTAInvariantTest (256 runs, 8,192 calls)
│   └── DESTABench.t.sol          # 20 isolated cold-storage L1 benchmarks (incl. depth-64 O(1) slash & full EAS SSTORE)
'@
    },
    @{
        Old = @'
# 1. Run full 39-test Foundry conformance, adversarial regression & 3,000-run fuzz suite
forge test --gas-report

# 2. Run isolated cold-storage L1 benchmarks (prints exact EIP-2929 + EIP-2028/EIP-7623 L1 tx gas)
forge test --match-contract DESTABench -vv
'@
        New = @'
# 1. Run full 45-test Foundry conformance, adversarial, 3,000-run fuzz & 8,192-call stateful invariant suite
forge test --gas-report

# 2. Run isolated cold-storage L1 benchmarks (prints exact EIP-2929 + EIP-2028/EIP-7623 L1 tx gas)
FOUNDRY_ISOLATE=true forge test --match-contract DESTABench -vv
'@
    }
)

$patches["scripts\bench_sim.py"] = @(
    @{
        Old = @'
            total_gas += 50_580.0 if chunk == 1 else (31_400.0 + 19_180.0 * chunk)
'@
        New = @'
            total_gas += 50_627.0 if chunk == 1 else (31_816.0 + 19_788.6 * chunk)
'@
    },
    @{
        Old = @'
def da_tier_costs(
    payload_bytes: List[int],
    base_cid_gas: float = 50_580.0,
    base_blob_exec_gas: float = 50_407.0,
) -> Dict[int, Dict[str, float]]:
'@
        New = @'
def da_tier_costs(
    payload_bytes: List[int],
    base_cid_gas: float = 50_627.0,
    base_blob_exec_gas: float = 59_346.0,
) -> Dict[int, Dict[str, float]]:
'@
    },
    @{
        Old = @'
    parser.add_argument("--base-cid-gas", type=float, default=50_580.0)
    parser.add_argument("--base-blob-exec-gas", type=float, default=50_407.0)
'@
        New = @'
    parser.add_argument("--base-cid-gas", type=float, default=50_627.0)
    parser.add_argument("--base-blob-exec-gas", type=float, default=59_346.0)
'@
    }
)

$staged = [ordered]@{}
$totalHunks = 0

foreach ($rel in $patches.Keys) {
    $fullPath = Join-Path $RepoPath $rel
    if (-not (Test-Path $fullPath)) { throw "Missing file: $fullPath" }
    $raw = [System.IO.File]::ReadAllText($fullPath, [System.Text.Encoding]::UTF8)
    $hadCrlf = $raw.Contains("`r`n")
    $norm = $raw.Replace("`r`n", "`n")

    $i = 0
    foreach ($h in $patches[$rel]) {
        $oldNorm = $h.Old.Replace("`r`n", "`n")
        $newNorm = $h.New.Replace("`r`n", "`n")
        $first = $norm.IndexOf($oldNorm, [System.StringComparison]::Ordinal)
        if ($first -lt 0) { throw "Hunk #$i failed to match in '$rel'." }
        if ($norm.IndexOf($oldNorm, $first + $oldNorm.Length, [System.StringComparison]::Ordinal) -ge 0) {
            throw "Hunk #$i matched multiple times in '$rel'."
        }
        $norm = $norm.Substring(0, $first) + $newNorm + $norm.Substring($first + $oldNorm.Length)
        $i++
        $totalHunks++
    }
    if ($hadCrlf) { $norm = $norm.Replace("`n", "`r`n") }
    $staged[$fullPath] = @{ Rel = $rel; Content = $norm; Hunks = $i }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
foreach ($fullPath in $staged.Keys) {
    $e = $staged[$fullPath]
    [System.IO.File]::WriteAllText($fullPath, $e.Content, $utf8NoBom)
    Write-Host ("  [OK] {0} ({1} hunks)" -f $e.Rel, $e.Hunks) -ForegroundColor Green
}

Write-Host "`nApplied $totalHunks v1.1.0 sync hunks across $($staged.Count) files in $RepoPath." -ForegroundColor Cyan
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  git -C `"$RepoPath`" diff --stat"
Write-Host "  git -C `"$RepoPath`" add README.md scripts/bench_sim.py"
Write-Host "  git -C `"$RepoPath`" commit -m `"Sync README and simulator baselines to v1.1.0`""
Write-Host "  git -C `"$RepoPath`" tag -a v1.1.0 -m `"DESTA v1.1.0`""
Write-Host "  git -C `"$RepoPath`" push origin main --tags"
