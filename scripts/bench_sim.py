#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Deterministic 30,000-epoch Gilbert-Elliott channel, real cryptographic DESTA
sealing/verification harness (Keccak-256 + NIST P-256 ECDSA), and post-Fusaka
EIP-7623 / EIP-7918 DA cost simulator."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple

import numpy as np

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSig
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
    from cryptography.hazmat.primitives.asymmetric import utils as _crypto_utils
    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False

SEED_LABEL = b"DESTA-BENCH-V2"
WINDOW_SIZE = 2048        # Primary channel window size (d = 11)
EPOCHS_PER_REGIME = 10_000
CRYPTO_TRIAL_D = 6        # Per-trial full Merkle + P-256 window (N = 64, 1,500 A1 + 1,500 A4 trials)
TRIALS_PER_REGIME = 500

# =============================================================================
# 1. Exact Ethereum Keccak-256 (Scalar + Vectorized NumPy uint64 SIMD)
# =============================================================================

_RC_TUPLE = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_RC_NP = np.array(_RC_TUPLE, dtype=np.uint64)
_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rol64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def keccak256(data: bytes) -> bytes:
    """Arbitrary-length Ethereum Keccak-256 (0x01 domain padding, rate = 136 B)."""
    rate = 136
    state = [0] * 25
    pad_len = rate - (len(data) % rate)
    padded = bytearray(data) + bytearray(pad_len)
    padded[len(data)] ^= 0x01
    padded[-1] ^= 0x80

    for off in range(0, len(padded), rate):
        for i in range(17):
            state[i] ^= int.from_bytes(padded[off + 8 * i : off + 8 * (i + 1)], "little")
        for rc in _RC_TUPLE:
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
            for i in range(25):
                state[i] ^= d[i % 5]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(state[x + 5 * y], _ROT[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y] & _MASK64) & b[(x + 2) % 5 + 5 * y])
            state[0] ^= rc
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))


def keccak256_batch_single_block(msgs: np.ndarray) -> np.ndarray:
    """Vectorized Keccak-256 over (B, L) uint8 array with L < 136 bytes."""
    batch_sz, msg_len = msgs.shape
    assert msg_len < 136
    buf = np.zeros((batch_sz, 136), dtype=np.uint8)
    buf[:, :msg_len] = msgs
    buf[:, msg_len] ^= 0x01
    buf[:, 135] ^= 0x80

    state = np.zeros((25, batch_sz), dtype=np.uint64)
    state[:17] = buf.view("<u8").T.copy()
    b = np.empty_like(state)

    for rc in _RC_NP:
        c0 = state[0] ^ state[5] ^ state[10] ^ state[15] ^ state[20]
        c1 = state[1] ^ state[6] ^ state[11] ^ state[16] ^ state[21]
        c2 = state[2] ^ state[7] ^ state[12] ^ state[17] ^ state[22]
        c3 = state[3] ^ state[8] ^ state[13] ^ state[18] ^ state[23]
        c4 = state[4] ^ state[9] ^ state[14] ^ state[19] ^ state[24]
        d0 = c4 ^ ((c1 << np.uint64(1)) | (c1 >> np.uint64(63)))
        d1 = c0 ^ ((c2 << np.uint64(1)) | (c2 >> np.uint64(63)))
        d2 = c1 ^ ((c3 << np.uint64(1)) | (c3 >> np.uint64(63)))
        d3 = c2 ^ ((c4 << np.uint64(1)) | (c4 >> np.uint64(63)))
        d4 = c3 ^ ((c0 << np.uint64(1)) | (c0 >> np.uint64(63)))
        for y in range(0, 25, 5):
            state[y] ^= d0
            state[y + 1] ^= d1
            state[y + 2] ^= d2
            state[y + 3] ^= d3
            state[y + 4] ^= d4
        for x in range(5):
            for y in range(5):
                r = _ROT[x][y]
                s = state[x + 5 * y]
                b[y + 5 * ((2 * x + 3 * y) % 5)] = ((s << np.uint64(r)) | (s >> np.uint64(64 - r))) if r else s
        for y in range(0, 25, 5):
            state[y]     = b[y]     ^ ((~b[y + 1]) & b[y + 2])
            state[y + 1] = b[y + 1] ^ ((~b[y + 2]) & b[y + 3])
            state[y + 2] = b[y + 2] ^ ((~b[y + 3]) & b[y + 4])
            state[y + 3] = b[y + 3] ^ ((~b[y + 4]) & b[y])
            state[y + 4] = b[y + 4] ^ ((~b[y])     & b[y + 1])
        state[0] ^= rc

    return state[:4].T.copy().view(np.uint8).reshape(batch_sz, 32)


# Verify exact Ethereum Keccak-256 (scalar + vectorized) parity on import
assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"\xb0").hex() == "7309e659d3b54b90dd276da6f341ea74b95ec755e381715e7140b0cef2f8d99f"
assert keccak256_batch_single_block(np.array([[0xB0]], dtype=np.uint8))[0].tobytes() == keccak256(b"\xb0")


# =============================================================================
# 2. NIST P-256 (secp256r1) Low-s ECDSA Signer & EIP-7951 Verifier
# =============================================================================

R1_P  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
R1_B  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
R1_N  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
R1_HN = R1_N >> 1
R1_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
R1_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _jac_double(x1: int, y1: int, z1: int) -> Tuple[int, int, int]:
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    xx = (x1 * x1) % R1_P
    yy = (y1 * y1) % R1_P
    yyyy = (yy * yy) % R1_P
    zz = (z1 * z1) % R1_P
    s = (2 * ((x1 + yy) ** 2 - xx - yyyy)) % R1_P
    m = (3 * (x1 - zz) * (x1 + zz)) % R1_P
    x3 = (m * m - 2 * s) % R1_P
    y3 = (m * (s - x3) - 8 * yyyy) % R1_P
    z3 = ((y1 + z1) ** 2 - yy - zz) % R1_P
    return (x3, y3, z3)


def _jac_add(x1: int, y1: int, z1: int, x2: int, y2: int, z2: int) -> Tuple[int, int, int]:
    if z1 == 0:
        return (x2, y2, z2)
    if z2 == 0:
        return (x1, y1, z1)
    z1z1 = (z1 * z1) % R1_P
    z2z2 = (z2 * z2) % R1_P
    u1 = (x1 * z2z2) % R1_P
    u2 = (x2 * z1z1) % R1_P
    s1 = (y1 * z2 * z2z2) % R1_P
    s2 = (y2 * z1 * z1z1) % R1_P
    h = (u2 - u1) % R1_P
    r = (2 * (s2 - s1)) % R1_P
    if h == 0:
        return _jac_double(x1, y1, z1) if r == 0 else (0, 1, 0)
    i = (4 * h * h) % R1_P
    j = (h * i) % R1_P
    v = (u1 * i) % R1_P
    x3 = (r * r - j - 2 * v) % R1_P
    y3 = (r * (v - x3) - 2 * s1 * j) % R1_P
    z3 = (((z1 + z2) ** 2 - z1z1 - z2z2) * h) % R1_P
    return (x3, y3, z3)


def _to_affine(x: int, y: int, z: int) -> Optional[Tuple[int, int]]:
    if z == 0:
        return None
    zi = pow(z, R1_P - 2, R1_P)
    zi2 = (zi * zi) % R1_P
    return ((x * zi2) % R1_P, (y * zi2 * zi) % R1_P)


def _build_radix256_table(px: int, py: int) -> List[List[Tuple[int, int, int]]]:
    tbl: List[List[Tuple[int, int, int]]] = []
    base = (px, py, 1)
    for _ in range(32):
        row = [(0, 1, 0), base]
        for _ in range(2, 256):
            row.append(_jac_add(*row[-1], *base))
        tbl.append(row)
        for _ in range(8):
            base = _jac_double(*base)
    return tbl


def _mul_table(k: int, tbl: List[List[Tuple[int, int, int]]]) -> Optional[Tuple[int, int]]:
    x, y, z = 0, 1, 0
    for w in range(32):
        byte_val = (k >> (8 * w)) & 0xFF
        if byte_val:
            x, y, z = _jac_add(x, y, z, *tbl[w][byte_val])
    return _to_affine(x, y, z)


class P256KeyPair:
    """FIPS 186-5 / EIP-7951 P-256 signer and low-s verifier (OpenSSL C fast path + pure-Python fallback)."""

    _G_TBL: Optional[List[List[Tuple[int, int, int]]]] = None

    def __init__(self, sk: int) -> None:
        assert 0 < sk < R1_N
        self.sk = sk
        if _HAS_CRYPTOGRAPHY:
            self._priv = _crypto_ec.derive_private_key(sk, _crypto_ec.SECP256R1())
            self._pub = self._priv.public_key()
            nums = self._pub.public_numbers()
            self.qx, self.qy = nums.x, nums.y
            self._q_tbl = None
        else:
            if P256KeyPair._G_TBL is None:
                P256KeyPair._G_TBL = _build_radix256_table(R1_GX, R1_GY)
            pt = _mul_table(sk, P256KeyPair._G_TBL)
            assert pt is not None
            self.qx, self.qy = pt
            self._q_tbl = _build_radix256_table(self.qx, self.qy)

    @property
    def pk_encoded(self) -> bytes:
        return self.qx.to_bytes(32, "big") + self.qy.to_bytes(32, "big")

    def sign_digest(self, digest32: bytes, nonce_salt: bytes = b"") -> bytes:
        assert len(digest32) == 32
        if _HAS_CRYPTOGRAPHY and not nonce_salt:
            der = self._priv.sign(digest32, _crypto_ec.ECDSA(_crypto_utils.Prehashed(_crypto_hashes.SHA256())))
            r, s = _crypto_utils.decode_dss_signature(der)
            if s > R1_HN:
                s = R1_N - s
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")

        if P256KeyPair._G_TBL is None:
            P256KeyPair._G_TBL = _build_radix256_table(R1_GX, R1_GY)
        z = int.from_bytes(digest32, "big") % R1_N
        k_seed = hmac.new(self.sk.to_bytes(32, "big"), digest32 + nonce_salt, hashlib.sha256).digest()
        k = (int.from_bytes(k_seed, "big") % (R1_N - 1)) + 1
        pt = _mul_table(k, P256KeyPair._G_TBL)
        assert pt is not None
        r = pt[0] % R1_N
        assert r != 0
        s = (pow(k, R1_N - 2, R1_N) * (z + r * self.sk)) % R1_N
        assert s != 0
        if s > R1_HN:
            s = R1_N - s
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify_low_s(self, digest32: bytes, sig64: bytes) -> bool:
        if len(digest32) != 32 or len(sig64) != 64:
            return False
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r == 0 or r >= R1_N or s == 0 or s > R1_HN:
            return False
        if _HAS_CRYPTOGRAPHY:
            der = _crypto_utils.encode_dss_signature(r, s)
            try:
                self._pub.verify(der, digest32, _crypto_ec.ECDSA(_crypto_utils.Prehashed(_crypto_hashes.SHA256())))
                return True
            except _CryptoInvalidSig:
                return False

        assert P256KeyPair._G_TBL is not None and self._q_tbl is not None
        z = int.from_bytes(digest32, "big") % R1_N
        w = pow(s, R1_N - 2, R1_N)
        u1 = (z * w) % R1_N
        u2 = (r * w) % R1_N
        p1 = _mul_table(u1, P256KeyPair._G_TBL)
        p2 = _mul_table(u2, self._q_tbl)
        if p1 is None and p2 is None:
            return False
        if p1 is None:
            rx, _ = p2  # type: ignore[misc]
        elif p2 is None:
            rx, _ = p1
        else:
            pt = _to_affine(*_jac_add(p1[0], p1[1], 1, p2[0], p2[1], 1))
            if pt is None:
                return False
            rx, _ = pt
        return (rx % R1_N) == r


# =============================================================================
# 3. Real DESTA Hardware-Sealing & Verifier Automaton (Exact Solidity Parity)
# =============================================================================

CHAIN_ID = 31337
VERIFIER_ADDR = bytes.fromhex("5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f")


def build_domain_separator(chain_id: int = CHAIN_ID, addr: bytes = VERIFIER_ADDR) -> bytes:
    dom_th = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    return keccak256(
        dom_th
        + keccak256(b"DESTA")
        + keccak256(b"1")
        + chain_id.to_bytes(32, "big")
        + addr.rjust(32, b"\x00")
    )


DOMAIN_SEP = build_domain_separator()
EPOCH_TYPEHASH = keccak256(
    b"EpochAttestation(bytes32 deviceId,uint64 epoch,bytes32 stateHead,bytes32 merkleRoot,"
    b"bytes32 bitmaskHash,uint32 gapCount,uint32 excursionCount,uint8 daMode,bytes32 daCommitment)"
)


@dataclass
class EpochAttestationPy:
    device_id: bytes
    epoch: int
    state_head: bytes
    merkle_root: bytes
    bitmask_hash: bytes
    gap_count: int
    excursion_count: int
    da_mode: int
    da_commitment: bytes


def struct_hash_py(att: EpochAttestationPy) -> bytes:
    return keccak256(
        EPOCH_TYPEHASH
        + att.device_id
        + att.epoch.to_bytes(32, "big")
        + att.state_head
        + att.merkle_root
        + att.bitmask_hash
        + att.gap_count.to_bytes(32, "big")
        + att.excursion_count.to_bytes(32, "big")
        + att.da_mode.to_bytes(32, "big")
        + att.da_commitment
    )


def eip712_digest_py(att: EpochAttestationPy, dom_sep: bytes = DOMAIN_SEP) -> bytes:
    return keccak256(b"\x19\x01" + dom_sep + struct_hash_py(att))


def pack_bitmask_msb(present_flags: np.ndarray) -> bytes:
    n = int(present_flags.shape[0])
    pad = (-n) % 8
    bits = (
        np.concatenate([present_flags.astype(np.uint8), np.zeros(pad, dtype=np.uint8)])
        if pad
        else present_flags.astype(np.uint8)
    )
    return np.packbits(bits, bitorder="big").tobytes()


def merkle_tree_and_proofs(
    epoch: int,
    present_flags: np.ndarray,
    salts16: np.ndarray,
    sample_hashes32: np.ndarray,
    reasons: np.ndarray,
) -> Tuple[bytes, List[np.ndarray]]:
    n = int(present_flags.shape[0])
    ep_bytes = np.frombuffer(epoch.to_bytes(8, "big"), dtype=np.uint8)
    slot_u16 = np.arange(n, dtype=">u2").view(np.uint8).reshape(n, 2)

    leaves = np.empty((n, 32), dtype=np.uint8)
    pres_idx = np.nonzero(present_flags)[0]
    gap_idx  = np.nonzero(~present_flags)[0]

    if pres_idx.size > 0:
        m_pres = np.empty((pres_idx.size, 59), dtype=np.uint8)
        m_pres[:, 0] = 0x00
        m_pres[:, 1:9] = ep_bytes
        m_pres[:, 9:11] = slot_u16[pres_idx]
        m_pres[:, 11:27] = salts16[pres_idx]
        m_pres[:, 27:59] = sample_hashes32[pres_idx]
        leaves[pres_idx] = keccak256_batch_single_block(m_pres)

    if gap_idx.size > 0:
        m_gap = np.empty((gap_idx.size, 12), dtype=np.uint8)
        m_gap[:, 0] = 0x02
        m_gap[:, 1:9] = ep_bytes
        m_gap[:, 9:11] = slot_u16[gap_idx]
        m_gap[:, 11] = reasons[gap_idx]
        leaves[gap_idx] = keccak256_batch_single_block(m_gap)

    levels: List[np.ndarray] = [leaves]
    cur = leaves
    while cur.shape[0] > 1:
        half = cur.shape[0] >> 1
        internal = np.empty((half, 65), dtype=np.uint8)
        internal[:, 0] = 0x01
        internal[:, 1:33] = cur[0::2]
        internal[:, 33:65] = cur[1::2]
        cur = keccak256_batch_single_block(internal)
        levels.append(cur)

    return levels[-1][0].tobytes(), levels


def get_merkle_proof(levels: List[np.ndarray], slot_idx: int) -> List[bytes]:
    proof: List[bytes] = []
    idx = slot_idx
    for lvl in levels[:-1]:
        proof.append(lvl[idx ^ 1].tobytes())
        idx >>= 1
    return proof


def verify_positional_proof(root: bytes, leaf: bytes, slot_idx: int, proof: List[bytes]) -> bool:
    cur = leaf
    for r, sib in enumerate(proof):
        if ((slot_idx >> r) & 1) == 0:
            cur = keccak256(b"\x01" + cur + sib)
        else:
            cur = keccak256(b"\x01" + sib + cur)
    return cur == root


class DESTAVerifierAutomaton:
    def __init__(self, key: P256KeyPair, log2_window: int, salt32: bytes) -> None:
        self.key = key
        self.d = log2_window
        self.n = 1 << log2_window
        self.device_id = keccak256(
            b"DESTA_DEV_V1"
            + CHAIN_ID.to_bytes(32, "big")
            + VERIFIER_ADDR
            + bytes([0x02])
            + keccak256(key.pk_encoded)
            + salt32
        )
        self.h0 = keccak256(b"DESTA_V1" + CHAIN_ID.to_bytes(32, "big") + VERIFIER_ADDR + self.device_id)
        self.head96 = self.h0[:12]
        self.epoch = 0
        self.cumulative_gaps = 0
        self.cumulative_excursions = 0
        self.active = True
        self.slashed = False

    def anchor_epoch(self, att: EpochAttestationPy, prev_head: bytes, sig: bytes) -> bool:
        if not self.active or self.slashed:
            return False
        if att.device_id != self.device_id or att.epoch != self.epoch + 1:
            return False
        if att.gap_count < 0 or att.gap_count > self.n:
            return False
        if att.excursion_count < 0 or att.excursion_count > (self.n - att.gap_count):
            return False
        if prev_head[:12] != self.head96:
            return False
        recomputed = keccak256(
            prev_head
            + att.epoch.to_bytes(8, "big")
            + att.merkle_root
            + att.bitmask_hash
            + att.excursion_count.to_bytes(4, "big")
        )
        if recomputed != att.state_head:
            return False
        if not self.key.verify_low_s(eip712_digest_py(att), sig):
            return False

        self.head96 = recomputed[:12]
        self.epoch = att.epoch
        self.cumulative_gaps += att.gap_count
        self.cumulative_excursions += att.excursion_count
        return True

    def challenge_equivocation(
        self,
        att_a: EpochAttestationPy,
        sig_a: bytes,
        att_b: EpochAttestationPy,
        sig_b: bytes,
    ) -> bool:
        if att_a.epoch == 0 or att_a.epoch != att_b.epoch:
            return False
        if att_a.device_id != self.device_id or att_b.device_id != self.device_id:
            return False
        xi_a = struct_hash_py(att_a)
        xi_b = struct_hash_py(att_b)
        if xi_a == xi_b:
            return False
        if not self.key.verify_low_s(eip712_digest_py(att_a), sig_a):
            return False
        if not self.key.verify_low_s(eip712_digest_py(att_b), sig_b):
            return False
        self.active = False
        self.slashed = True
        return True

    def challenge_bitmask_fraud(
        self,
        att: EpochAttestationPy,
        sig: bytes,
        bitmask: bytes,
        slot_idx: int = 0,
        leaf_data: bytes = b"",
        proof: Optional[List[bytes]] = None,
    ) -> bool:
        if att.device_id != self.device_id or att.epoch == 0:
            return False
        if not self.key.verify_low_s(eip712_digest_py(att), sig):
            return False
        expected_len = (self.n + 7) >> 3
        if len(bitmask) != expected_len or keccak256(bitmask) != att.bitmask_hash:
            return False

        if len(leaf_data) == 0:
            pad_invalid = False
            if self.n < 8:
                pad_mask = (1 << (8 - self.n)) - 1
                if (bitmask[0] & pad_mask) != 0:
                    pad_invalid = True
            ones = sum(b.bit_count() for b in bitmask)
            if not pad_invalid and ones <= self.n and (self.n - ones) == att.gap_count:
                return False
            self.active = False
            self.slashed = True
            return True

        if proof is None or slot_idx >= self.n or len(proof) != self.d:
            return False
        bit_present = ((bitmask[slot_idx >> 3] >> (7 - (slot_idx & 7))) & 1) == 1
        ep_slot = att.epoch.to_bytes(8, "big") + slot_idx.to_bytes(2, "big")
        if (not bit_present) and len(leaf_data) == 48:
            leaf_hash = keccak256(b"\x00" + ep_slot + leaf_data)
        elif bit_present and len(leaf_data) == 1:
            leaf_hash = keccak256(b"\x02" + ep_slot + leaf_data)
        else:
            return False
        if not verify_positional_proof(att.merkle_root, leaf_hash, slot_idx, proof):
            return False
        self.active = False
        self.slashed = True
        return True


# =============================================================================
# 4. 30,000-Epoch Gilbert-Elliott Channel & Live Cryptographic A1/A4 Trials
# =============================================================================


@dataclass(frozen=True)
class RegimeConfig:
    name: str
    alpha: float
    beta: float
    p_good: float
    p_bad: float
    brownout_prob: float
    excursion_prob: float


@dataclass
class RegimeSummary:
    regime: str
    alpha: float
    beta: float
    p_good: float
    p_bad: float
    brownout_prob: float
    epochs: int
    window_size: int
    total_slots: int
    total_gaps: int
    empirical_loss_pct: float
    empirical_avail_pct: float
    epochs_with_gap: int
    brownout_epochs: int
    max_single_epoch_gaps: int
    max_partition_backlog_epochs: int
    p99_partition_backlog_epochs: int
    amortized_batch_gas_per_epoch: float
    sla_window_pass_tau_avail_pct: float
    sla_window_pass_tau_eff_pct: float
    crypto_trial_window: int
    honest_epochs_anchored: int
    a1_culling_detected: int
    a1_culling_trials: int
    a4_false_slashes: int
    a4_false_slash_trials: int


REGIMES: List[RegimeConfig] = [
    RegimeConfig("Nominal",  0.0005, 0.1000, 0.001, 0.85, 0.000, 0.02),
    RegimeConfig("Degraded", 0.0035, 0.0667, 0.002, 0.95, 0.005, 0.05),
    RegimeConfig("Severe",   0.0080, 0.0350, 0.005, 0.99, 0.030, 0.10),
]


def simulate_regime(
    cfg: RegimeConfig,
    seed_offset: int,
    key: P256KeyPair,
    num_trials: int = TRIALS_PER_REGIME,
) -> RegimeSummary:
    seed_u32 = int.from_bytes(hashlib.sha256(b"DESTA-BENCH-V1").digest()[:4], "big") + seed_offset
    rng = np.random.default_rng(seed_u32)

    total_slots = EPOCHS_PER_REGIME * WINDOW_SIZE
    is_bad = np.zeros(total_slots, dtype=np.bool_)
    state = 0
    pos = 0
    while pos < total_slots:
        p_leave = cfg.alpha if state == 0 else cfg.beta
        dwell = int(rng.geometric(p_leave))
        end = min(total_slots, pos + dwell)
        if state == 1:
            is_bad[pos:end] = True
        pos = end
        state = 1 - state

    is_bad_mat = is_bad.reshape((EPOCHS_PER_REGIME, WINDOW_SIZE))
    u = rng.random((EPOCHS_PER_REGIME, WINDOW_SIZE), dtype=np.float32)
    erased = np.where(is_bad_mat, u < cfg.p_bad, u < cfg.p_good)

    bo_mask = rng.random(EPOCHS_PER_REGIME) < cfg.brownout_prob
    bo_cuts = rng.integers(0, WINDOW_SIZE, size=EPOCHS_PER_REGIME)
    for ep in np.nonzero(bo_mask)[0]:
        erased[ep, bo_cuts[ep] :] = True

    ep_gaps = erased.sum(axis=1)
    total_gaps = int(ep_gaps.sum())
    loss_pct = (total_gaps / total_slots) * 100.0
    avail_pct = 100.0 - loss_pct

    # Partition backlog queue depths & amortized anchorEpochBatch L1 gas (Table II linear fit: 31,816 + 19,788.6 * m)
    offline_ep = (ep_gaps >= (WINDOW_SIZE // 4)) | bo_mask
    batches: List[int] = []
    q = 0
    for is_off in offline_ep:
        if is_off:
            q += 1
        else:
            batches.append(q + 1)
            q = 0
    if q > 0:
        batches.append(q)
    batches_arr = np.array(batches, dtype=np.int64)
    max_backlog = int(batches_arr.max())
    p99_backlog = int(np.percentile(batches_arr, 99))
    total_gas = 0.0
    for m_run in batches:
        rem = m_run
        while rem > 0:
            chunk = min(64, rem)
            total_gas += 50_627.0 if chunk == 1 else (31_816.0 + 19_788.6 * chunk)
            rem -= chunk
    amortized_gas = total_gas / EPOCHS_PER_REGIME

    # 100-epoch SLA window pass rates (tau_avail Eq. 15 vs. wall-clock tau_eff Eq. 21 under brownout time dilution)
    win_ep = 100
    n_wins = EPOCHS_PER_REGIME // win_ep
    win_gaps = ep_gaps[: n_wins * win_ep].reshape(n_wins, win_ep).sum(axis=1)
    win_bos  = bo_mask[: n_wins * win_ep].reshape(n_wins, win_ep).sum(axis=1)
    tau_avail = 1.0 - (win_gaps / (win_ep * WINDOW_SIZE))
    tau_eff = ((win_ep * WINDOW_SIZE) - win_gaps) / ((win_ep + win_bos) * WINDOW_SIZE)
    sla_pass_avail = float((tau_avail >= 0.95).mean() * 100.0)
    sla_pass_eff   = float((tau_eff   >= 0.95).mean() * 100.0)

    n_trial = 1 << CRYPTO_TRIAL_D
    verifier = DESTAVerifierAutomaton(
        key=key,
        log2_window=CRYPTO_TRIAL_D,
        salt32=hashlib.sha256(SEED_LABEL + cfg.name.encode()).digest(),
    )
    prev_head = verifier.h0

    honest_anchored = 0
    a1_detected = 0
    a4_false_slashes = 0

    sampled_epochs = rng.choice(EPOCHS_PER_REGIME, size=num_trials, replace=False)

    for t_idx, src_ep in enumerate(sampled_epochs):
        ep_num = t_idx + 1
        present = ~erased[src_ep, :n_trial].copy()
        if not present.any():
            present[0] = True

        excur_flags = present & (rng.random(n_trial) < cfg.excursion_prob)
        first_pres = int(np.nonzero(present)[0][0])
        excur_flags[first_pres] = True

        salts16 = rng.integers(0, 256, size=(n_trial, 16), dtype=np.uint8)
        samples32 = rng.integers(0, 256, size=(n_trial, 32), dtype=np.uint8)
        reasons = np.where(bo_mask[src_ep], 0x01, 0x02).astype(np.uint8) * np.ones(n_trial, dtype=np.uint8)

        root_bytes, levels = merkle_tree_and_proofs(ep_num, present, salts16, samples32, reasons)
        bm_bytes = pack_bitmask_msb(present)
        bm_hash = keccak256(bm_bytes)
        gap_cnt = int(n_trial - int(present.sum()))
        excur_cnt = int(excur_flags.sum())
        da_comm = keccak256(f"cid-{cfg.name}-{ep_num}".encode())

        state_head = keccak256(
            prev_head
            + ep_num.to_bytes(8, "big")
            + root_bytes
            + bm_hash
            + excur_cnt.to_bytes(4, "big")
        )
        honest_att = EpochAttestationPy(
            device_id=verifier.device_id,
            epoch=ep_num,
            state_head=state_head,
            merkle_root=root_bytes,
            bitmask_hash=bm_hash,
            gap_count=gap_cnt,
            excursion_count=excur_cnt,
            da_mode=0x02,
            da_commitment=da_comm,
        )
        honest_sig = key.sign_digest(eip712_digest_py(honest_att))

        atk_kind = t_idx % 5
        if atk_kind == 0:
            tampered_head = keccak256(
                prev_head + ep_num.to_bytes(8, "big") + root_bytes + bm_hash + (0).to_bytes(4, "big")
            )
            bad_att = EpochAttestationPy(
                verifier.device_id, ep_num, tampered_head, root_bytes, bm_hash, gap_cnt, 0, 0x02, da_comm
            )
            rejected = not verifier.anchor_epoch(bad_att, prev_head, honest_sig)
        elif atk_kind == 1:
            new_g = min(n_trial, gap_cnt + 1)
            bad_att = EpochAttestationPy(
                verifier.device_id, ep_num, state_head, root_bytes, bm_hash, new_g, 0, 0x02, da_comm
            )
            rejected = not verifier.anchor_epoch(bad_att, prev_head, honest_sig)
        elif atk_kind == 2:
            culled_pres = present.copy()
            culled_pres[first_pres] = False
            c_root, _ = merkle_tree_and_proofs(ep_num, culled_pres, salts16, samples32, reasons)
            c_bm = keccak256(pack_bitmask_msb(culled_pres))
            c_head = keccak256(
                prev_head + ep_num.to_bytes(8, "big") + c_root + c_bm + (excur_cnt - 1).to_bytes(4, "big")
            )
            bad_att = EpochAttestationPy(
                verifier.device_id, ep_num, c_head, c_root, c_bm, gap_cnt + 1, excur_cnt - 1, 0x02, da_comm
            )
            rejected = not verifier.anchor_epoch(bad_att, prev_head, honest_sig)
        elif atk_kind == 3:
            skip_att = EpochAttestationPy(
                verifier.device_id, ep_num + 1, state_head, root_bytes, bm_hash, gap_cnt, excur_cnt, 0x02, da_comm
            )
            rejected = not verifier.anchor_epoch(skip_att, prev_head, honest_sig)
        else:
            proof = get_merkle_proof(levels, first_pres)
            fake_gap_leaf = keccak256(
                b"\x02" + ep_num.to_bytes(8, "big") + first_pres.to_bytes(2, "big") + b"\x01"
            )
            rejected = not verify_positional_proof(root_bytes, fake_gap_leaf, first_pres, proof)

        if rejected:
            a1_detected += 1

        if verifier.anchor_epoch(honest_att, prev_head, honest_sig):
            honest_anchored += 1
        prev_head = state_head

        f_kind = t_idx % 4
        if f_kind == 0:
            resig = key.sign_digest(eip712_digest_py(honest_att), nonce_salt=b"benign-retry")
            slashed = verifier.challenge_equivocation(honest_att, honest_sig, honest_att, resig)
        elif f_kind == 1:
            slashed = verifier.challenge_bitmask_fraud(honest_att, honest_sig, bm_bytes)
        elif f_kind == 2:
            proof = get_merkle_proof(levels, first_pres)
            leaf_data = salts16[first_pres].tobytes() + samples32[first_pres].tobytes()
            slashed = verifier.challenge_bitmask_fraud(
                honest_att, honest_sig, bm_bytes, first_pres, leaf_data, proof
            )
        else:
            tampered_bm = bytearray(bm_bytes)
            tampered_bm[0] ^= 0x80
            slashed = verifier.challenge_bitmask_fraud(honest_att, honest_sig, bytes(tampered_bm))

        if slashed:
            a4_false_slashes += 1

    return RegimeSummary(
        regime=cfg.name,
        alpha=cfg.alpha,
        beta=cfg.beta,
        p_good=cfg.p_good,
        p_bad=cfg.p_bad,
        brownout_prob=cfg.brownout_prob,
        epochs=EPOCHS_PER_REGIME,
        window_size=WINDOW_SIZE,
        total_slots=total_slots,
        total_gaps=total_gaps,
        empirical_loss_pct=round(loss_pct, 4),
        empirical_avail_pct=round(avail_pct, 4),
        epochs_with_gap=int((ep_gaps > 0).sum()),
        brownout_epochs=int(bo_mask.sum()),
        max_single_epoch_gaps=int(ep_gaps.max()),
        max_partition_backlog_epochs=max_backlog,
        p99_partition_backlog_epochs=p99_backlog,
        amortized_batch_gas_per_epoch=round(amortized_gas, 1),
        sla_window_pass_tau_avail_pct=round(sla_pass_avail, 2),
        sla_window_pass_tau_eff_pct=round(sla_pass_eff, 2),
        crypto_trial_window=n_trial,
        honest_epochs_anchored=honest_anchored,
        a1_culling_detected=a1_detected,
        a1_culling_trials=num_trials,
        a4_false_slashes=a4_false_slashes,
        a4_false_slash_trials=num_trials,
    )


# =============================================================================
# 5. Post-Fusaka DA Cost Model (EIP-7623 Calldata Floor + EIP-7918 Blob Reserve)
# =============================================================================

GAS_PER_BLOB = 131_072.0
EIP7918_BLOB_BASE_COST = 8_192.0  # Exact 1/16 (0.0625) execution-gas reserve floor per blob
USABLE_BLOB_BYTES = 126_976.0     # 4,096 BLS12-381 field elements * 31 usable payload bytes


def da_tier_costs(
    payload_bytes: List[int],
    base_cid_gas: float = 50_627.0,
    base_blob_exec_gas: float = 59_346.0,
) -> Dict[int, Dict[str, float]]:
    # Exact measured test_Bench_03 calldata split (516 B total -> EIP-7623 floor 34,230)
    base_nz = 269.0
    base_z  = 247.0

    out: Dict[int, Dict[str, float]] = {}
    for l_bytes in payload_bytes:
        l_pad = ((l_bytes + 31) // 32) * 32
        nz = int(round(0.95 * l_bytes))
        z = l_pad - nz

        exec_01 = base_cid_gas + (16.0 * nz + 4.0 * z) + (30.0 + 6.0 * (l_pad // 32)) + 128.0
        floor_01 = 21_000.0 + 10.0 * ((base_z + z) + 4.0 * (base_nz + nz))
        mode01_gas = max(exec_01, floor_01)

        k_mux = max(1.0, float(math.floor(USABLE_BLOB_BYTES / l_bytes)))
        mode03_1to1_reserve = base_blob_exec_gas + EIP7918_BLOB_BASE_COST
        mode03_mux_reserve  = base_blob_exec_gas + (EIP7918_BLOB_BASE_COST / k_mux)
        mode03_mux_10x      = base_blob_exec_gas + ((10.0 * EIP7918_BLOB_BASE_COST) / k_mux)

        out[l_bytes] = {
            "mode01_calldata_eip7623_gas": round(mode01_gas, 1),
            "mode02_cidv1_gas": round(base_cid_gas, 1),
            "mode03_1to1_eip7918_floor_gas_eq": round(mode03_1to1_reserve, 1),
            "mode03_mux_eip7918_floor_gas_eq": round(mode03_mux_reserve, 1),
            "mode03_mux_10x_reserve_gas_eq": round(mode03_mux_10x, 1),
            "blobs_mux_epochs_per_blob": int(k_mux),
        }
    return out


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="DESTA 30k-epoch channel & cryptographic benchmark")
    parser.add_argument("--base-cid-gas", type=float, default=50_627.0)
    parser.add_argument("--base-blob-exec-gas", type=float, default=59_346.0)
    parser.add_argument("--trials-per-regime", type=int, default=TRIALS_PER_REGIME)
    parser.add_argument("--out", type=str, default="")
    args = parser.parse_args()

    t0 = time.perf_counter()
    hw_key = P256KeyPair(0x4445535441)
    summaries = [
        simulate_regime(cfg, i, hw_key, num_trials=args.trials_per_regime)
        for i, cfg in enumerate(REGIMES)
    ]
    da_table = da_tier_costs(
        [256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536],
        base_cid_gas=args.base_cid_gas,
        base_blob_exec_gas=args.base_blob_exec_gas,
    )
    elapsed = time.perf_counter() - t0

    report = {
        "license": "CC0-1.0",
        "seed_label": SEED_LABEL.decode("utf-8"),
        "elapsed_sec": round(elapsed, 3),
        "eip7918_blob_base_cost_exec_gas": int(EIP7918_BLOB_BASE_COST),
        "eip7918_reserve_ratio": "1/16 (0.0625)",
        "regimes": [asdict(s) for s in summaries],
        "da_costs": da_table,
    }
    encoded = json.dumps(report, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(encoded + "\n")
    print(encoded)


if __name__ == "__main__":
    main()
