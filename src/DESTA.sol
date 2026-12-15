// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IDESTA} from "./interfaces/IDESTA.sol";

/// @title DESTA — Reference EVM Verifier Registry
/// @notice Curve-agile, O(1)-storage, gap-evident hardware telemetry attestation registry.
contract DESTA is IDESTA {
    // =========================================================================
    // Cryptographic & Protocol Constants
    // =========================================================================

    /// @dev secp256k1 canonical low-s upper bound: floor(n_k / 2)
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    /// @dev NIST P-256 (secp256r1) field prime p_r, subgroup order n_r, half-order, and curve b_r
    uint256 internal constant R1_P =
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant R1_B =
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;

    /// @dev Signature scheme identifiers
    uint8 public constant ALG_SECP256K1 = 0x01;
    uint8 public constant ALG_SECP256R1 = 0x02;
    uint8 public constant ALG_ERC1271   = 0x03;

    /// @dev Data-availability mode identifiers
    uint8 public constant DA_NONE       = 0x00;
    uint8 public constant DA_CALLDATA   = 0x01;
    uint8 public constant DA_CIDV1      = 0x02;
    uint8 public constant DA_EIP4844    = 0x03;

    /// @dev cfg bitmasks (bits [0..31] of _packedState)
    uint32 internal constant FLAG_REHASH_SHA256 = 0x01;
    uint32 internal constant FLAG_ACTIVE        = 0x02;
    uint32 internal constant FLAG_ROTATED       = 0x04;
    uint32 internal constant FLAG_SLASHED       = 0x08;

    /// @dev ERC-1271 magic return value & bounded staticcall gas stipend
    bytes4  internal constant ERC1271_MAGIC   = 0x1626ba7e;
    uint256 internal constant ERC1271_GAS_CAP = 100_000;

    /// @dev Maximum epoch window exponent d (N = 2^16 = 65,536)
    uint8 internal constant MAX_LOG2_WINDOW = 16;

    // =========================================================================
    // EIP-712 Typehashes & Cached Domain Separator
    // =========================================================================

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 internal constant NAME_HASH    = keccak256("DESTA");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    bytes32 public constant EPOCH_ATTESTATION_TYPEHASH = keccak256(
        "EpochAttestation(bytes32 deviceId,uint64 epoch,bytes32 stateHead,bytes32 merkleRoot,"
        "bytes32 bitmaskHash,uint32 gapCount,uint8 daMode,bytes32 daCommitment)"
    );

    bytes32 public constant KEY_ROTATION_TYPEHASH = keccak256(
        "KeyRotation(bytes32 oldDeviceId,bytes32 newDeviceId,uint64 rotationEpoch)"
    );

    bytes32 public constant DEVICE_REVOCATION_TYPEHASH = keccak256(
        "DeviceRevocation(bytes32 deviceId,uint8 reasonCode,uint64 finalEpoch)"
    );

    uint256 internal immutable _CACHED_CHAIN_ID;
    bytes32 internal immutable _CACHED_DOMAIN_SEPARATOR;

    // =========================================================================
    // Storage Layout (O(1) Mutable Word per Device + Immutable Key Bindings)
    // =========================================================================

    /// @dev Single 256-bit packed slot: [head96 (96b) | epoch (64b) | cumulativeGaps (64b) | cfg (32b)]
    mapping(bytes32 deviceId => uint256 packed) internal _packedState;

    /// @dev Immutable key bindings (isolated from hot continuity slot)
    mapping(bytes32 deviceId => address keyOrGateway) internal _keyAddr;
    mapping(bytes32 deviceId => uint256 qx) internal _p256Qx;
    mapping(bytes32 deviceId => uint256 qy) internal _p256Qy;
    mapping(bytes32 deviceId => address admin) internal _admin;

    /// @dev Rotation lineage pointers (gap-preserving key lifecycle & slashing propagation)
    mapping(bytes32 deviceId => bytes32 prevId) internal _predecessorOf;
    mapping(bytes32 deviceId => bytes32 nextId) internal _successorOf;

    // =========================================================================
    // Constructor
    // =========================================================================

    constructor() {
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator();
    }

    // =========================================================================
    // Device Registration & Lifecycle
    // =========================================================================

    /// @inheritdoc IDESTA
    function registerDevice(
        uint8 alg,
        uint8 log2Window,
        bool rehashSha256,
        bytes calldata pkEncoded,
        bytes32 salt,
        address admin
    ) external returns (bytes32 deviceId) {
        if (log2Window > MAX_LOG2_WINDOW) revert InvalidWindowExponent(log2Window);

        deviceId = _deriveDeviceId(alg, pkEncoded, salt);
        if (_packedState[deviceId] != 0) revert DeviceAlreadyRegistered(deviceId);

        _storeValidatedKey(deviceId, alg, pkEncoded);
        _admin[deviceId] = admin;

        bytes32 h0 = keccak256(abi.encodePacked("DESTA_V1", block.chainid, address(this), deviceId));
        uint32 cfg = _packCfg(alg, log2Window, rehashSha256, FLAG_ACTIVE);
        _packedState[deviceId] = _packState(bytes12(h0), 0, 0, cfg);

        emit DeviceRegistered(deviceId, alg, log2Window, pkEncoded, admin);
    }

    /// @inheritdoc IDESTA
    function anchorEpoch(
        EpochAttestation calldata att,
        bytes32 prevStateHead,
        bytes calldata sig,
        bytes calldata daAux
    ) external {
        bytes32 deviceId = att.deviceId;
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        (bytes12 head96, uint64 curEpoch, uint64 curGaps, uint32 cfg) = _unpackState(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        uint64 expectedEpoch = curEpoch + 1;
        if (att.epoch != expectedEpoch) revert InvalidEpochSequence(expectedEpoch, att.epoch);

        uint32 windowSize = uint32(1) << ((cfg >> 8) & 0x1f);
        if (att.gapCount > windowSize) revert InvalidGapCount(att.gapCount, windowSize);

        bytes12 providedHead96 = bytes12(prevStateHead);
        if (providedHead96 != head96) revert InvalidChainLink(head96, providedHead96);

        bytes32 recomputedHead = keccak256(
            abi.encodePacked(prevStateHead, att.epoch, att.merkleRoot, att.bitmaskHash)
        );
        if (recomputedHead != att.stateHead) {
            revert InvalidStateHead(recomputedHead, att.stateHead);
        }

        bytes32 digest = _toTypedDataHash(_hashEpochAttestation(att));
        if (!_verifySig(deviceId, cfg, digest, sig)) {
            revert InvalidSignature(deviceId, uint8(cfg >> 16));
        }

        bytes32 resolvedDaPtr = _resolveDA(att.daMode, att.daCommitment, daAux);

        uint64 newGaps = curGaps + att.gapCount;
        _packedState[deviceId] = _packState(bytes12(recomputedHead), expectedEpoch, newGaps, cfg);

        emit EpochAnchored(
            deviceId,
            expectedEpoch,
            recomputedHead,
            att.merkleRoot,
            att.bitmaskHash,
            att.gapCount,
            att.daMode,
            resolvedDaPtr
        );
    }

    /// @inheritdoc IDESTA
    function anchorEpochBatch(
        EpochAttestation[] calldata atts,
        bytes32 initialPrevHead,
        bytes[] calldata sigs,
        bytes[] calldata daAuxs
    ) external {
        uint256 len = atts.length;
        if (len == 0) revert EmptyBatch();
        if (sigs.length != len || daAuxs.length != len) revert ArrayLengthMismatch();

        bytes32 deviceId = atts[0].deviceId;
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        (bytes12 head96, uint64 curEpoch, uint64 curGaps, uint32 cfg) = _unpackState(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        bytes12 providedInit96 = bytes12(initialPrevHead);
        if (providedInit96 != head96) revert InvalidChainLink(head96, providedInit96);

        uint32 windowSize = uint32(1) << ((cfg >> 8) & 0x1f);
        bytes32 domSep = domainSeparator();
        bytes32 rollingPrev = initialPrevHead;

        for (uint256 i = 0; i < len; ) {
            EpochAttestation calldata att = atts[i];
            if (att.deviceId != deviceId) revert DeviceUnknown(att.deviceId);

            unchecked {
                curEpoch += 1;
            }
            if (att.epoch != curEpoch) revert InvalidEpochSequence(curEpoch, att.epoch);
            if (att.gapCount > windowSize) revert InvalidGapCount(att.gapCount, windowSize);

            bytes32 recomputedHead = keccak256(
                abi.encodePacked(rollingPrev, att.epoch, att.merkleRoot, att.bitmaskHash)
            );
            if (recomputedHead != att.stateHead) {
                revert InvalidStateHead(recomputedHead, att.stateHead);
            }

            bytes32 digest = keccak256(
                abi.encodePacked(bytes2(0x1901), domSep, _hashEpochAttestation(att))
            );
            if (!_verifySig(deviceId, cfg, digest, sigs[i])) {
                revert InvalidSignature(deviceId, uint8(cfg >> 16));
            }

            bytes32 resolvedDaPtr = _resolveDA(att.daMode, att.daCommitment, daAuxs[i]);

            rollingPrev = recomputedHead;
            curGaps += att.gapCount;

            emit EpochAnchored(
                deviceId,
                curEpoch,
                recomputedHead,
                att.merkleRoot,
                att.bitmaskHash,
                att.gapCount,
                att.daMode,
                resolvedDaPtr
            );

            unchecked {
                ++i;
            }
        }

        // Single amortized SSTORE for the entire backlog
        _packedState[deviceId] = _packState(bytes12(rollingPrev), curEpoch, curGaps, cfg);
    }

    // =========================================================================
    // Stateless Fraud-Proof Challenges (Equivocation & Bitmask Inconsistency)
    // =========================================================================

    /// @inheritdoc IDESTA
    function challengeEquivocation(
        EpochAttestation calldata attA,
        bytes calldata sigA,
        EpochAttestation calldata attB,
        bytes calldata sigB
    ) external {
        bytes32 deviceId = attA.deviceId;
        if (attB.deviceId != deviceId || attA.epoch == 0 || attA.epoch != attB.epoch) {
            revert FraudProofInvalid();
        }

        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        (, , , uint32 cfg) = _unpackState(packed);
        if ((cfg & FLAG_SLASHED) != 0) revert FraudProofInvalid();

        bytes32 xiA = _hashEpochAttestation(attA);
        bytes32 xiB = _hashEpochAttestation(attB);
        // Benign re-signing of identical payload with a fresh ECDSA nonce cannot slash
        if (xiA == xiB) revert FraudProofInvalid();

        bytes32 domSep = domainSeparator();
        bytes32 digestA = keccak256(abi.encodePacked(bytes2(0x1901), domSep, xiA));
        bytes32 digestB = keccak256(abi.encodePacked(bytes2(0x1901), domSep, xiB));

        if (!_verifySig(deviceId, cfg, digestA, sigA) || !_verifySig(deviceId, cfg, digestB, sigB)) {
            revert FraudProofInvalid();
        }

        _slashDevice(deviceId, attA.epoch, 0x01);
    }

    /// @inheritdoc IDESTA
    function challengeBitmaskFraud(
        EpochAttestation calldata att,
        bytes calldata sig,
        bytes calldata bitmask,
        uint16 slotIdx,
        bytes calldata leafData,
        bytes32[] calldata proof
    ) external {
        bytes32 deviceId = att.deviceId;
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        (, , , uint32 cfg) = _unpackState(packed);
        if ((cfg & FLAG_SLASHED) != 0) revert FraudProofInvalid();

        bytes32 digest = _toTypedDataHash(_hashEpochAttestation(att));
        if (!_verifySig(deviceId, cfg, digest, sig)) {
            revert FraudProofInvalid();
        }

        if (keccak256(bitmask) != att.bitmaskHash) revert FraudProofInvalid();

        uint8 log2Win = uint8((cfg >> 8) & 0x1f);
        uint32 windowSize = uint32(1) << log2Win;
        uint256 expectedLen = (uint256(windowSize) + 7) >> 3;
        if (bitmask.length != expectedLen) {
            revert InvalidBitmaskLength(expectedLen, bitmask.length);
        }

        // Case 1: Popcount or trailing-zero-padding mismatch (fraudType = 0x02)
        if (leafData.length == 0) {
            bool badPadding = false;
            if (windowSize < 8) {
                uint8 padMask = uint8((1 << (8 - windowSize)) - 1);
                badPadding = (uint8(bitmask[0]) & padMask) != 0;
            }
            uint32 presentCount = _popcountBitmask(bitmask, windowSize);
            if (!badPadding && (windowSize - presentCount) == att.gapCount) {
                revert FraudProofInvalid();
            }
            _slashDevice(deviceId, att.epoch, 0x02);
            return;
        }

        // Case 2: Merkle leaf tag contradicts B_e[slotIdx] (fraudType = 0x03)
        if (slotIdx >= windowSize || proof.length != log2Win) revert FraudProofInvalid();

        uint8 bitVal = (uint8(bitmask[slotIdx >> 3]) >> (7 - (slotIdx & 7))) & 1;

        if (leafData.length == 48) {
            // Valid 0x00 present leaf where bitmask claims GAP (0)
            if (bitVal != 0) revert FraudProofInvalid();
            bytes16 salt = bytes16(leafData[0:16]);
            bytes32 sampleHash = bytes32(leafData[16:48]);
            if (!_verifySampleInclusion(att.merkleRoot, att.epoch, slotIdx, salt, sampleHash, proof)) {
                revert FraudProofInvalid();
            }
        } else if (leafData.length == 1) {
            // Valid 0x02 gap sentinel where bitmask claims PRESENT (1)
            if (bitVal != 1) revert FraudProofInvalid();
            uint8 reasonCode = uint8(leafData[0]);
            if (!_verifyGapSentinel(att.merkleRoot, att.epoch, slotIdx, reasonCode, proof)) {
                revert FraudProofInvalid();
            }
        } else {
            revert FraudProofInvalid();
        }

        _slashDevice(deviceId, att.epoch, 0x03);
    }

    // =========================================================================
    // Gap-Preserving Key Rotation & Monotone Emergency Revocation
    // =========================================================================

    /// @inheritdoc IDESTA
    function rotateDeviceKey(
        bytes32 oldDeviceId,
        uint8 newAlg,
        bool newRehashSha256,
        bytes calldata newPkEncoded,
        bytes32 newSalt,
        bytes calldata dualAuthSig
    ) external returns (bytes32 newDeviceId) {
        uint256 oldPacked = _packedState[oldDeviceId];
        if (oldPacked == 0) revert DeviceUnknown(oldDeviceId);

        (bytes12 head96, uint64 rotEpoch, uint64 cumGaps, uint32 oldCfg) = _unpackState(oldPacked);
        if ((oldCfg & FLAG_ACTIVE) == 0) revert DeviceInactive(oldDeviceId);

        newDeviceId = _deriveDeviceId(newAlg, newPkEncoded, newSalt);
        if (_packedState[newDeviceId] != 0) revert DeviceAlreadyRegistered(newDeviceId);

        uint8 log2Win = uint8((oldCfg >> 8) & 0x1f);
        uint32 newCfg = _packCfg(newAlg, log2Win, newRehashSha256, FLAG_ACTIVE);

        // Store validated successor key prior to optional dual-sig verification (reverts atomically on failure)
        _storeValidatedKey(newDeviceId, newAlg, newPkEncoded);

        if (dualAuthSig.length == 0) {
            if (msg.sender != _admin[oldDeviceId]) revert Unauthorized();
        } else {
            (bytes memory oldSig, bytes memory newSig) = abi.decode(dualAuthSig, (bytes, bytes));
            bytes32 rotHash = keccak256(
                abi.encode(KEY_ROTATION_TYPEHASH, oldDeviceId, newDeviceId, rotEpoch)
            );
            bytes32 digest = _toTypedDataHash(rotHash);
            if (
                !_verifySig(oldDeviceId, oldCfg, digest, oldSig) ||
                !_verifySig(newDeviceId, newCfg, digest, newSig)
            ) {
                revert Unauthorized();
            }
        }

        // Freeze outgoing device (monotone deactivation) while preserving key for historical challenges
        uint32 retiredCfg = (oldCfg & ~FLAG_ACTIVE) | FLAG_ROTATED;
        _packedState[oldDeviceId] = _packState(head96, rotEpoch, cumGaps, retiredCfg);

        // Initialize successor inheriting exact chain head, epoch counter, and cumulative gap ledger
        _packedState[newDeviceId] = _packState(head96, rotEpoch, cumGaps, newCfg);
        _admin[newDeviceId] = _admin[oldDeviceId];
        _predecessorOf[newDeviceId] = oldDeviceId;
        _successorOf[oldDeviceId] = newDeviceId;

        emit DeviceKeyRotated(oldDeviceId, newDeviceId, rotEpoch);
    }

    /// @inheritdoc IDESTA
    function revokeDevice(
        bytes32 deviceId,
        uint8 reasonCode,
        bytes calldata selfSig
    ) external {
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        (bytes12 head96, uint64 finalEpoch, uint64 cumGaps, uint32 cfg) = _unpackState(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        if (selfSig.length == 0) {
            if (msg.sender != _admin[deviceId]) revert Unauthorized();
        } else {
            bytes32 revHash = keccak256(
                abi.encode(DEVICE_REVOCATION_TYPEHASH, deviceId, reasonCode, finalEpoch)
            );
            bytes32 digest = _toTypedDataHash(revHash);
            if (!_verifySig(deviceId, cfg, digest, selfSig)) revert Unauthorized();
        }

        // Permanently clear active flag; leave (head96, finalEpoch, cumGaps) intact for auditing
        _packedState[deviceId] = _packState(head96, finalEpoch, cumGaps, cfg & ~FLAG_ACTIVE);

        emit DeviceRevoked(deviceId, reasonCode, finalEpoch);
    }

    // =========================================================================
    // View & Pure Audit Verifiers
    // =========================================================================

    /// @inheritdoc IDESTA
    function getDeviceState(bytes32 deviceId) external view returns (PackedState memory state) {
        (state.head96, state.epoch, state.cumulativeGaps, state.cfg) = _unpackState(
            _packedState[deviceId]
        );
    }

    /// @inheritdoc IDESTA
    function predecessorOf(bytes32 deviceId) external view returns (bytes32) {
        return _predecessorOf[deviceId];
    }

    /// @inheritdoc IDESTA
    function domainSeparator() public view returns (bytes32) {
        return block.chainid == _CACHED_CHAIN_ID
            ? _CACHED_DOMAIN_SEPARATOR
            : _buildDomainSeparator();
    }

    /// @inheritdoc IDESTA
    function verifySampleInclusion(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        bytes16 salt,
        bytes32 sampleHash,
        bytes32[] calldata proof
    ) external pure returns (bool) {
        return _verifySampleInclusion(merkleRoot, epoch, slotIdx, salt, sampleHash, proof);
    }

    /// @inheritdoc IDESTA
    function verifyGapSentinel(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        uint8 reasonCode,
        bytes32[] calldata proof
    ) external pure returns (bool) {
        return _verifyGapSentinel(merkleRoot, epoch, slotIdx, reasonCode, proof);
    }

    // =========================================================================
    // Internal Cryptographic, Packing & Resolution Helpers
    // =========================================================================

    function _buildDomainSeparator() internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                NAME_HASH,
                VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    function _deriveDeviceId(
        uint8 alg,
        bytes calldata pkEncoded,
        bytes32 salt
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "DESTA_DEV_V1",
                block.chainid,
                address(this),
                alg,
                keccak256(pkEncoded),
                salt
            )
        );
    }

    function _hashEpochAttestation(EpochAttestation calldata att) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                EPOCH_ATTESTATION_TYPEHASH,
                att.deviceId,
                att.epoch,
                att.stateHead,
                att.merkleRoot,
                att.bitmaskHash,
                att.gapCount,
                att.daMode,
                att.daCommitment
            )
        );
    }

    function _toTypedDataHash(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), structHash));
    }

    function _storeValidatedKey(bytes32 deviceId, uint8 alg, bytes calldata pkEncoded) internal {
        if (alg == ALG_SECP256K1) {
            if (pkEncoded.length != 20) revert InvalidSchemeOrKey(alg);
            address signer = address(bytes20(pkEncoded));
            if (signer == address(0)) revert InvalidSchemeOrKey(alg);
            _keyAddr[deviceId] = signer;
            return;
        }
        if (alg == ALG_SECP256R1) {
            if (pkEncoded.length != 64) revert InvalidSchemeOrKey(alg);
            uint256 qx = uint256(bytes32(pkEncoded[0:32]));
            uint256 qy = uint256(bytes32(pkEncoded[32:64]));
            if (!_isOnP256Curve(qx, qy)) revert InvalidSchemeOrKey(alg);
            _p256Qx[deviceId] = qx;
            _p256Qy[deviceId] = qy;
            return;
        }
        if (alg == ALG_ERC1271) {
            if (pkEncoded.length != 20) revert InvalidSchemeOrKey(alg);
            address gw = address(bytes20(pkEncoded));
            if (gw == address(0) || gw.code.length == 0) revert InvalidSchemeOrKey(alg);
            _keyAddr[deviceId] = gw;
            return;
        }
        revert InvalidSchemeOrKey(alg);
    }

    /// @dev Validates (qx, qy) lies on NIST P-256: y^2 == x^3 - 3x + b_r (mod p_r) and != O
    function _isOnP256Curve(uint256 qx, uint256 qy) internal pure returns (bool) {
        if (qx >= R1_P || qy >= R1_P || (qx == 0 && qy == 0)) return false;
        uint256 lhs = mulmod(qy, qy, R1_P);
        uint256 x3 = mulmod(mulmod(qx, qx, R1_P), qx, R1_P);
        uint256 threeX = mulmod(3, qx, R1_P);
        uint256 rhs = addmod(addmod(x3, R1_P - threeX, R1_P), R1_B, R1_P);
        return lhs == rhs;
    }

    function _verifySig(
        bytes32 deviceId,
        uint32 cfg,
        bytes32 digest,
        bytes memory sig
    ) internal view returns (bool ok) {
        uint8 alg = uint8(cfg >> 16);

        if (alg == ALG_SECP256K1) {
            if (sig.length != 65) return false;
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly ("memory-safe") {
                r := mload(add(sig, 0x20))
                s := mload(add(sig, 0x40))
                v := byte(0, mload(add(sig, 0x60)))
            }
            if (r == bytes32(0) || uint256(s) == 0 || uint256(s) > K1_HALF_N) return false;
            if (v != 27 && v != 28) return false;
            address rec = ecrecover(digest, v, r, s);
            return rec != address(0) && rec == _keyAddr[deviceId];
        }

        if (alg == ALG_SECP256R1) {
            if (sig.length != 64) return false;
            uint256 r;
            uint256 s;
            assembly ("memory-safe") {
                r := mload(add(sig, 0x20))
                s := mload(add(sig, 0x40))
            }
            if (r == 0 || r >= R1_N || s == 0 || s > R1_HALF_N) return false;

            bytes32 m = (cfg & FLAG_REHASH_SHA256) != 0
                ? sha256(abi.encodePacked(digest))
                : digest;

            uint256 qx = _p256Qx[deviceId];
            uint256 qy = _p256Qy[deviceId];

            assembly ("memory-safe") {
                let p := mload(0x40)
                mstore(p, m)
                mstore(add(p, 0x20), r)
                mstore(add(p, 0x40), s)
                mstore(add(p, 0x60), qx)
                mstore(add(p, 0x80), qy)
                let callOk := staticcall(gas(), 0x100, p, 0xa0, p, 0x20)
                ok := and(callOk, and(eq(returndatasize(), 0x20), eq(mload(p), 1)))
            }
            return ok;
        }

        if (alg == ALG_ERC1271) {
            address gw = _keyAddr[deviceId];
            (bool callOk, bytes memory ret) = gw.staticcall{gas: ERC1271_GAS_CAP}(
                abi.encodeWithSelector(ERC1271_MAGIC, digest, sig)
            );
            return callOk && ret.length >= 32
                && bytes4(abi.decode(ret, (bytes32))) == ERC1271_MAGIC;
        }

        return false;
    }

    function _resolveDA(
        uint8 daMode,
        bytes32 daCommitment,
        bytes calldata daAux
    ) internal view returns (bytes32 resolved) {
        if (daMode == DA_NONE) {
            if (daCommitment != bytes32(0) || daAux.length != 0) {
                revert InvalidDACommitment(daMode, bytes32(0), daCommitment);
            }
            return bytes32(0);
        }
        if (daMode == DA_CALLDATA) {
            bytes32 actual = keccak256(daAux);
            if (actual != daCommitment) {
                revert InvalidDACommitment(daMode, daCommitment, actual);
            }
            return daCommitment;
        }
        if (daMode == DA_CIDV1) {
            if (daCommitment == bytes32(0) || daAux.length != 0) {
                revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            }
            return daCommitment;
        }
        if (daMode == DA_EIP4844) {
            // daAux encodes uint8 blobIdx (1 byte) or uint8 blobIdx || uint32 blobOffset (5 bytes)
            if (daAux.length != 1 && daAux.length != 5) {
                revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            }
            uint8 blobIdx = uint8(daAux[0]);
            bytes32 vB = blobhash(blobIdx);
            if (vB == bytes32(0)) revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            if (daCommitment != bytes32(0) && daCommitment != vB) {
                revert InvalidDACommitment(daMode, daCommitment, vB);
            }
            return vB;
        }
        revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
    }

    /// @dev Marks device slashed and propagates conviction forward across any rotated descendants
    function _slashDevice(bytes32 deviceId, uint64 epoch, uint8 fraudType) internal {
        bytes32 cur = deviceId;
        while (cur != bytes32(0)) {
            uint256 packed = _packedState[cur];
            (bytes12 h96, uint64 ep, uint64 gaps, uint32 c) = _unpackState(packed);
            if ((c & FLAG_SLASHED) == 0) {
                uint32 slashedCfg = (c & ~FLAG_ACTIVE) | FLAG_SLASHED;
                _packedState[cur] = _packState(h96, ep, gaps, slashedCfg);
                emit DeviceSlashed(cur, epoch, fraudType, msg.sender);
            }
            cur = _successorOf[cur];
        }
    }

    function _verifySampleInclusion(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        bytes16 salt,
        bytes32 sampleHash,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        if (proof.length > MAX_LOG2_WINDOW) return false;
        if (uint256(slotIdx) >= (uint256(1) << proof.length)) return false;

        bytes32 node = keccak256(abi.encodePacked(uint8(0x00), epoch, slotIdx, salt, sampleHash));
        return _foldPositionalProof(node, slotIdx, proof) == merkleRoot;
    }

    function _verifyGapSentinel(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        uint8 reasonCode,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        if (proof.length > MAX_LOG2_WINDOW) return false;
        if (uint256(slotIdx) >= (uint256(1) << proof.length)) return false;

        bytes32 node = keccak256(abi.encodePacked(uint8(0x02), epoch, slotIdx, reasonCode));
        return _foldPositionalProof(node, slotIdx, proof) == merkleRoot;
    }

    function _foldPositionalProof(
        bytes32 leaf,
        uint16 slotIdx,
        bytes32[] calldata proof
    ) internal pure returns (bytes32 h) {
        h = leaf;
        uint256 idx = slotIdx;
        uint256 len = proof.length;
        for (uint256 i = 0; i < len; ) {
            bytes32 sib = proof[i];
            if ((idx & 1) == 0) {
                h = keccak256(abi.encodePacked(uint8(0x01), h, sib));
            } else {
                h = keccak256(abi.encodePacked(uint8(0x01), sib, h));
            }
            idx >>= 1;
            unchecked {
                ++i;
            }
        }
    }

    /// @dev Branchless 256-bit SWAR parallel popcount across MSB-first bitmask (exact for 0..256 bits/word)
    function _popcountBitmask(bytes calldata bitmask, uint32 windowSize)
        internal
        pure
        returns (uint32 count)
    {
        assembly ("memory-safe") {
            let m1  := 0x5555555555555555555555555555555555555555555555555555555555555555
            let m2  := 0x3333333333333333333333333333333333333333333333333333333333333333
            let m4  := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
            let m8  := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let h16 := 0x0001000100010001000100010001000100010001000100010001000100010001

            let base := bitmask.offset
            switch lt(windowSize, 256)
            case 1 {
                let x := shr(sub(256, windowSize), calldataload(base))
                x := sub(x, and(shr(1, x), m1))
                x := add(and(x, m2), and(shr(2, x), m2))
                x := and(add(x, shr(4, x)), m4)
                x := and(add(x, shr(8, x)), m8)
                count := shr(240, mul(x, h16))
            }
            default {
                let end := add(base, bitmask.length)
                for { let ptr := base } lt(ptr, end) { ptr := add(ptr, 32) } {
                    let x := calldataload(ptr)
                    x := sub(x, and(shr(1, x), m1))
                    x := add(and(x, m2), and(shr(2, x), m2))
                    x := and(add(x, shr(4, x)), m4)
                    x := and(add(x, shr(8, x)), m8)
                    count := add(count, shr(240, mul(x, h16)))
                }
            }
        }
    }

    function _packCfg(
        uint8 alg,
        uint8 log2Window,
        bool rehashSha256,
        uint32 statusFlags
    ) internal pure returns (uint32) {
        return (uint32(alg) << 16)
            | (uint32(log2Window & 0x1f) << 8)
            | statusFlags
            | (rehashSha256 ? FLAG_REHASH_SHA256 : 0);
    }

    function _packState(
        bytes12 head96,
        uint64 epoch,
        uint64 cumulativeGaps,
        uint32 cfg
    ) internal pure returns (uint256) {
        return (uint256(uint96(head96)) << 160)
            | (uint256(epoch) << 96)
            | (uint256(cumulativeGaps) << 32)
            | uint256(cfg);
    }

    function _unpackState(uint256 packed)
        internal
        pure
        returns (bytes12 head96, uint64 epoch, uint64 cumulativeGaps, uint32 cfg)
    {
        head96 = bytes12(uint96(packed >> 160));
        epoch = uint64(packed >> 96);
        cumulativeGaps = uint64(packed >> 32);
        cfg = uint32(packed);
    }
}
