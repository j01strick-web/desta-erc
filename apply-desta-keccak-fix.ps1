<#
.SYNOPSIS
    Fixes the 5 Keccak-f[1600] round constants (rounds 13-17) in scripts/bench_sim.py,
    adds Ethereum Keccak-256 scalar/vectorized self-test assertions, and syncs the
    inline batch-fit comment.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\apply-desta-keccak-fix.ps1
#>
param(
    [string]$RepoPath = "C:\Users\James\Documents\GitHub\desta-erc"
)

$ErrorActionPreference = "Stop"
$target = Join-Path $RepoPath "scripts\bench_sim.py"
if (-not (Test-Path $target)) {
    throw "File not found: $target"
}

$raw = [System.IO.File]::ReadAllText($target, [System.Text.Encoding]::UTF8)
$hadCrlf = $raw.Contains("`r`n")
$norm = $raw.Replace("`r`n", "`n")

$oldRc = @'
_RC_TUPLE = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x000000000000008B, 0x0000000000008089, 0x0000000000008003,
    0x0000000000008002, 0x0000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
'@.Replace("`r`n", "`n")

$newRc = @'
_RC_TUPLE = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
'@.Replace("`r`n", "`n")

$oldRet = "    return state[:4].T.copy().view(np.uint8).reshape(batch_sz, 32)"
$newRet = @'
    return state[:4].T.copy().view(np.uint8).reshape(batch_sz, 32)


# Verify exact Ethereum Keccak-256 (scalar + vectorized) parity on import
assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"\xb0").hex() == "7309e659d3b54b90dd276da6f341ea74b95ec755e381715e7140b0cef2f8d99f"
assert keccak256_batch_single_block(np.array([[0xB0]], dtype=np.uint8))[0].tobytes() == keccak256(b"\xb0")
'@.Replace("`r`n", "`n")

if (-not $norm.Contains($oldRc))  { throw "Keccak _RC_TUPLE block not found (already patched?)." }
if (-not $norm.Contains($oldRet)) { throw "keccak256_batch_single_block return line not found." }

$norm = $norm.Replace($oldRc, $newRc).Replace($oldRet, $newRet)

# Optional cleanup of inline comment if v1.1.0 sync patch was already applied
$oldComment = "linear fit: 31,400 + 19,180 * m)"
$newComment = "linear fit: 31,816 + 19,788.6 * m)"
if ($norm.Contains($oldComment)) {
    $norm = $norm.Replace($oldComment, $newComment)
}

if ($hadCrlf) { $norm = $norm.Replace("`n", "`r`n") }
[System.IO.File]::WriteAllText($target, $norm, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "  [OK] scripts\bench_sim.py (Keccak-f[1600] rounds 13-17 fixed + self-test assertions added)" -ForegroundColor Green
git -C $RepoPath diff scripts/bench_sim.py
