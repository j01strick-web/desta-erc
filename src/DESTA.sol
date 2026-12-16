// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IDESTA, IDESTASlashHook} from "./interfaces/IDESTA.sol";

/// @title DESTA — Deterministic Edge-State and Hardware Telemetry Attestation Registry
/// @notice Reference post-Fusaka (`EIP-7951` `0x100`) implementation of `IDESTA`.
contract DESTA is IDESTA {
    // =========================================================================
    // Protocol Constants & EIP-712 Typehashes
    // =========================================================================

    uint8 public constant ALG_SECP256K1 = 0x01;
    uint8 public constant ALG_SECP256R1 = 0x02;
    uint8 public constant ALG_ERC1271   = 0x03;

    uint8 public constant DA_NONE     = 0x00;
    uint8 public constant DA_CALLDATA = 0x01;
    uint8 public constant DA_CIDV1    = 0x02;
    uint8 public constant DA_EIP4844  = 0x03;

    uint8 public constant FRAUD_EQUIVOCATION     = 0x01;
    uint8 public constant FRAUD_BITMASK_POPCOUNT = 0x02;
    uint8 public constant FRAUD_BITMASK_TAG      = 0x03;

    uint32 internal constant FLAG_REHASH_SHA256 = 0x01;
    uint32 internal constant FLAG_ACTIVE        = 0x02;
    uint32 internal constant FLAG_ROTATED       = 0x04;
    uint32 internal constant FLAG_SLASHED       = 0x08;

    uint8 internal constant MAX_LOG2_WINDOW = 16;
    uint8 internal constant MAX_ROTATIONS   = 64;

    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;

    // Curve parameters: secp256k1 & NIST P-256 (secp256r1, FIPS 186-5 / SP 800-186)
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    uint256 internal constant R1_P =
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant R1_B =
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    bytes32 internal constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH    = keccak256("DESTA");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    bytes32 public constant EPOCH_ATTESTATION_TYPEHASH = keccak256(
        "EpochAttestation(bytes32 deviceId,uint64 epoch,bytes32 stateHead,bytes32 merkleRoot,"
        "bytes32 bitmaskHash,uint32 gapCount,uint32 excursionCount,uint8 daMode,bytes32 daCommitment)"
    );
    bytes32 public constant KEY_ROTATION_TYPEHASH =
        keccak256("KeyRotation(bytes32 oldDeviceId,bytes32 newDeviceId,uint64 rotationEpoch)");
    bytes32 public constant DEVICE_REVOCATION_TYPEHASH =
        keccak256("DeviceRevocation(bytes32 deviceId,uint8 reasonCode,uint64 finalEpoch)");

    uint256 internal immutable _cachedChainId;
    bytes32 internal immutable _cachedDomainSeparator;

    // =========================================================================
    // Persistent Registry Storage (Strictly O(1) Mutable Word per Device)
    // =========================================================================

    mapping(bytes32 => uint256) internal _packedState;
    mapping(bytes32 => address) internal _keyAddr;        // alg 0x01 EOA or alg 0x03 ERC-1271 contract
    mapping(bytes32 => uint256) internal _p256Qx;         // alg 0x02 affine X
    mapping(bytes32 => uint256) internal _p256Qy;         // alg 0x02 affine Y
    mapping(bytes32 => address) internal _admin;          // admin EOA or IDESTASlashHook staking vault
    mapping(bytes32 => bytes32) internal _rootOf;         // O(1) canonical genesis lineage root
    mapping(bytes32 => bytes32) internal _predecessor;    // newId => oldId
    mapping(bytes32 => bytes32) internal _successor;      // oldId => newId
    mapping(bytes32 => bytes32) internal _activeTip;      // rootId => active tip deviceId (0 => rootId)
    mapping(bytes32 => address) internal _relayer;        // rootId => authorized late-bound DA 0x03 relayer
    mapping(bytes32 => address) internal _slashedBy;      // rootId => winning fraud-proof challenger
    mapping(bytes32 => bool)    internal _registeredKeys; // keccak256(alg || pkEncoded) uniqueness guard

    constructor() {
        _cachedChainId = block.chainid;
        _cachedDomainSeparator = _buildDomainSeparator(block.chainid);
    }

    // =========================================================================
    // Lifecycle & State-Transition Entry Points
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

        _validateAndStoreKey(deviceId, alg, pkEncoded);
        _admin[deviceId] = admin;
        _rootOf[deviceId] = deviceId;

        bytes32 h0 = keccak256(abi.encodePacked("DESTA_V1", block.chainid, address(this), deviceId));
        uint32 cfg = _buildCfg(alg, log2Window, rehashSha256, 0);

        _packedState[deviceId] = _packState(bytes12(h0), 0, 0, 0, cfg);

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

        uint32 cfg = uint32(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        uint64 prevEpoch = uint64((packed >> 120) & 0xFFFFFFFFFF);
        uint64 expectedEpoch = prevEpoch + 1;
        if (att.epoch != expectedEpoch) revert InvalidEpochSequence(expectedEpoch, att.epoch);

        uint32 windowSize = uint32(1) << ((cfg >> 8) & 0x1F);
        if (att.gapCount > windowSize) revert InvalidGapCount(att.gapCount, windowSize);
        uint32 presentCount = windowSize - att.gapCount;
        if (att.excursionCount > presentCount) {
            revert InvalidExcursionCount(att.excursionCount, presentCount);
        }

        bytes12 head96 = bytes12(bytes32(packed));
        bytes12 providedHead96 = bytes12(prevStateHead);
        if (providedHead96 != head96) revert InvalidChainLink(head96, providedHead96);

        bytes32 recomputedHead = keccak256(
            abi.encodePacked(
                prevStateHead,
                att.epoch,
                att.merkleRoot,
                att.bitmaskHash,
                att.excursionCount
            )
        );
        if (recomputedHead != att.stateHead) revert InvalidStateHead(recomputedHead, att.stateHead);

        bytes32 resolvedDa = _resolveDA(deviceId, expectedEpoch, att.daMode, att.daCommitment, daAux);

        bytes32 digest = _hashTypedData(_structHash(att));
        if (!_verifySig(deviceId, cfg, digest, sig)) {
            revert InvalidSignature(deviceId, uint8(cfg >> 16));
        }

        uint48 newGaps = uint48((packed >> 72) & 0xFFFFFFFFFFFF) + uint48(att.gapCount);
        uint40 newExcur = uint40((packed >> 32) & 0xFFFFFFFFFF) + uint40(att.excursionCount);

        _packedState[deviceId] = _packState(
            bytes12(recomputedHead),
            uint40(expectedEpoch),
            newGaps,
            newExcur,
            cfg
        );

        emit EpochAnchored(
            deviceId,
            expectedEpoch,
            recomputedHead,
            att.merkleRoot,
            att.bitmaskHash,
            att.gapCount,
            att.excursionCount,
            att.daMode,
            resolvedDa
        );
    }

    /// @inheritdoc IDESTA
    function anchorEpochBatch(
        EpochAttestation[] calldata atts,
        bytes32 initialPrevHead,
        bytes[] calldata sigs,
        bytes[] calldata daAuxs
    ) external {
        uint256 m = atts.length;
        if (m == 0) revert EmptyBatch();
        if (sigs.length != m || daAuxs.length != m) revert ArrayLengthMismatch();

        bytes32 deviceId = atts[0].deviceId;
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        uint32 cfg = uint32(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        bytes12 head96 = bytes12(bytes32(packed));
        bytes12 providedInit96 = bytes12(initialPrevHead);
        if (providedInit96 != head96) revert InvalidChainLink(head96, providedInit96);

        uint64 curEpoch = uint64((packed >> 120) & 0xFFFFFFFFFF);
        uint48 cumGaps  = uint48((packed >> 72) & 0xFFFFFFFFFFFF);
        uint40 cumExcur = uint40((packed >> 32) & 0xFFFFFFFFFF);
        uint32 windowSize = uint32(1) << ((cfg >> 8) & 0x1F);
        bytes32 runningHead = initialPrevHead;
        bytes32 domSep = domainSeparator();

        for (uint256 i; i < m; ++i) {
            EpochAttestation calldata att = atts[i];
            if (att.deviceId != deviceId) revert DeviceUnknown(att.deviceId);

            ++curEpoch;
            if (att.epoch != curEpoch) revert InvalidEpochSequence(curEpoch, att.epoch);
            if (att.gapCount > windowSize) revert InvalidGapCount(att.gapCount, windowSize);
            uint32 presentCount = windowSize - att.gapCount;
            if (att.excursionCount > presentCount) {
                revert InvalidExcursionCount(att.excursionCount, presentCount);
            }

            bytes32 recomputedHead = keccak256(
                abi.encodePacked(
                    runningHead,
                    curEpoch,
                    att.merkleRoot,
                    att.bitmaskHash,
                    att.excursionCount
                )
            );
            if (recomputedHead != att.stateHead) {
                revert InvalidStateHead(recomputedHead, att.stateHead);
            }

            bytes32 resolvedDa = _resolveDA(deviceId, curEpoch, att.daMode, att.daCommitment, daAuxs[i]);

            bytes32 digest = keccak256(abi.encodePacked("\x19\x01", domSep, _structHash(att)));
            if (!_verifySig(deviceId, cfg, digest, sigs[i])) {
                revert InvalidSignature(deviceId, uint8(cfg >> 16));
            }

            runningHead = recomputedHead;
            cumGaps  += uint48(att.gapCount);
            cumExcur += uint40(att.excursionCount);

            emit EpochAnchored(
                deviceId,
                curEpoch,
                recomputedHead,
                att.merkleRoot,
                att.bitmaskHash,
                att.gapCount,
                att.excursionCount,
                att.daMode,
                resolvedDa
            );
        }

        _packedState[deviceId] = _packState(
            bytes12(runningHead),
            uint40(curEpoch),
            cumGaps,
            cumExcur,
            cfg
        );
    }

    /// @inheritdoc IDESTA
    function challengeEquivocation(
        EpochAttestation calldata attA,
        bytes calldata sigA,
        EpochAttestation calldata attB,
        bytes calldata sigB
    ) external {
        if (attA.epoch == 0 || attA.epoch != attB.epoch) revert FraudProofInvalid();

        bytes32 idA = attA.deviceId;
        bytes32 idB = attB.deviceId;
        uint256 packedA = _packedState[idA];
        uint256 packedB = _packedState[idB];
        if (packedA == 0) revert DeviceUnknown(idA);
        if (packedB == 0) revert DeviceUnknown(idB);

        bytes32 rootId = _rootOf[idA];
        if (rootId == bytes32(0) || rootId != _rootOf[idB]) revert FraudProofInvalid();

        bytes32 xiA = _structHash(attA);
        bytes32 xiB = _structHash(attB);
        if (idA == idB && xiA == xiB) revert FraudProofInvalid();

        bytes32 domSep = domainSeparator();
        bytes32 digA = keccak256(abi.encodePacked("\x19\x01", domSep, xiA));
        bytes32 digB = keccak256(abi.encodePacked("\x19\x01", domSep, xiB));

        if (!_verifySig(idA, uint32(packedA), digA, sigA)) revert FraudProofInvalid();
        if (!_verifySig(idB, uint32(packedB), digB, sigB)) revert FraudProofInvalid();

        _slashLineage(rootId, idA, attA.epoch, FRAUD_EQUIVOCATION);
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
        if (att.epoch == 0) revert FraudProofInvalid();

        uint32 cfg = uint32(packed);
        bytes32 digest = _hashTypedData(_structHash(att));
        if (!_verifySig(deviceId, cfg, digest, sig)) revert FraudProofInvalid();

        uint8 d = uint8((cfg >> 8) & 0x1F);
        uint32 windowSize = uint32(1) << d;
        if (att.gapCount > windowSize) revert FraudProofInvalid();

        uint256 expectedLen = (uint256(windowSize) + 7) >> 3;
        if (bitmask.length != expectedLen) {
            revert InvalidBitmaskLength(expectedLen, bitmask.length);
        }
        if (keccak256(bitmask) != att.bitmaskHash) revert FraudProofInvalid();

        bytes32 rootId = _rootOf[deviceId];

        if (leafData.length == 0) {
            bool paddingInvalid = false;
            if (windowSize < 8) {
                uint8 padMask = uint8((uint256(1) << (8 - windowSize)) - 1);
                if ((uint8(bitmask[0]) & padMask) != 0) {
                    paddingInvalid = true;
                }
            }
            uint256 ones = _popcountSWAR(bitmask);
            if (!paddingInvalid && ones <= windowSize && (windowSize - ones) == att.gapCount) {
                revert FraudProofInvalid();
            }
            _slashLineage(rootId, deviceId, att.epoch, FRAUD_BITMASK_POPCOUNT);
            return;
        }

        if (slotIdx >= windowSize || proof.length != d) revert FraudProofInvalid();
        bool bitPresent = ((uint8(bitmask[slotIdx >> 3]) >> (7 - (slotIdx & 7))) & 1) == 1;

        bytes32 leafHash;
        if (!bitPresent && leafData.length == 48) {
            bytes16 salt = bytes16(leafData[0:16]);
            bytes32 sampleHash = bytes32(leafData[16:48]);
            leafHash = keccak256(abi.encodePacked(uint8(0x00), att.epoch, slotIdx, salt, sampleHash));
        } else if (bitPresent && leafData.length == 1) {
            uint8 reasonCode = uint8(leafData[0]);
            leafHash = keccak256(abi.encodePacked(uint8(0x02), att.epoch, slotIdx, reasonCode));
        } else {
            revert FraudProofInvalid();
        }

        if (!_verifyPositionalProof(att.merkleRoot, leafHash, slotIdx, proof)) {
            revert FraudProofInvalid();
        }

        _slashLineage(rootId, deviceId, att.epoch, FRAUD_BITMASK_TAG);
    }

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

        uint32 oldCfg = uint32(oldPacked);
        if ((oldCfg & FLAG_ACTIVE) == 0 || (oldCfg & FLAG_SLASHED) != 0) {
            revert DeviceInactive(oldDeviceId);
        }

        uint8 depth = uint8(oldCfg >> 24);
        if (depth >= MAX_ROTATIONS) revert DeviceInactive(oldDeviceId);

        uint8 log2Window = uint8((oldCfg >> 8) & 0x1F);
        newDeviceId = _deriveDeviceId(newAlg, newPkEncoded, newSalt);
        if (_packedState[newDeviceId] != 0) revert DeviceAlreadyRegistered(newDeviceId);

        _validateAndStoreKey(newDeviceId, newAlg, newPkEncoded);

        uint64 rotEpoch = uint64((oldPacked >> 120) & 0xFFFFFFFFFF);
        uint32 newCfg = _buildCfg(newAlg, log2Window, newRehashSha256, depth + 1);

        if (dualAuthSig.length == 0) revert Unauthorized();
        (bytes memory oldSig, bytes memory newSig) = abi.decode(dualAuthSig, (bytes, bytes));

        bytes32 rotDigest = _hashTypedData(
            keccak256(abi.encode(KEY_ROTATION_TYPEHASH, oldDeviceId, newDeviceId, rotEpoch))
        );
        if (!_verifySig(oldDeviceId, oldCfg, rotDigest, oldSig)) revert Unauthorized();
        if (!_verifySig(newDeviceId, newCfg, rotDigest, newSig)) revert Unauthorized();

        uint32 frozenOldCfg = (oldCfg & ~FLAG_ACTIVE) | FLAG_ROTATED;
        _packedState[oldDeviceId] = (oldPacked & ~uint256(0xFFFFFFFF)) | uint256(frozenOldCfg);

        bytes32 rootId = _rootOf[oldDeviceId];
        _rootOf[newDeviceId]      = rootId;
        _admin[newDeviceId]       = _admin[oldDeviceId];
        _predecessor[newDeviceId] = oldDeviceId;
        _successor[oldDeviceId]   = newDeviceId;
        _activeTip[rootId]        = newDeviceId;

        _packedState[newDeviceId] = (oldPacked & ~uint256(0xFFFFFFFF)) | uint256(newCfg);

        emit DeviceKeyRotated(rootId, oldDeviceId, newDeviceId, rotEpoch);
    }

    /// @inheritdoc IDESTA
    function revokeDevice(
        bytes32 deviceId,
        uint8 reasonCode,
        bytes calldata selfSig
    ) external {
        uint256 packed = _packedState[deviceId];
        if (packed == 0) revert DeviceUnknown(deviceId);

        uint32 cfg = uint32(packed);
        if ((cfg & FLAG_ACTIVE) == 0) revert DeviceInactive(deviceId);

        uint64 finalEpoch = uint64((packed >> 120) & 0xFFFFFFFFFF);

        if (selfSig.length == 0) {
            if (msg.sender != _admin[deviceId]) revert Unauthorized();
        } else {
            bytes32 revDigest = _hashTypedData(
                keccak256(abi.encode(DEVICE_REVOCATION_TYPEHASH, deviceId, reasonCode, finalEpoch))
            );
            if (!_verifySig(deviceId, cfg, revDigest, selfSig)) revert Unauthorized();
        }

        uint32 revokedCfg = cfg & ~FLAG_ACTIVE;
        _packedState[deviceId] = (packed & ~uint256(0xFFFFFFFF)) | uint256(revokedCfg);

        emit DeviceRevoked(deviceId, reasonCode, finalEpoch);
    }

    /// @inheritdoc IDESTA
    function setRelayer(bytes32 deviceId, address relayer) external {
        bytes32 rootId = _rootOf[deviceId];
        if (rootId == bytes32(0)) revert DeviceUnknown(deviceId);
        if (msg.sender != _admin[rootId]) revert Unauthorized();
        _relayer[rootId] = relayer;
        emit RelayerUpdated(rootId, relayer);
    }

    // =========================================================================
    // View & Pure Audit Verifiers
    // =========================================================================

    /// @inheritdoc IDESTA
    function getDeviceState(bytes32 deviceId) external view returns (PackedState memory state) {
        uint256 packed = _packedState[deviceId];
        uint32 cfg = uint32(packed);
        if (packed != 0 && (cfg & FLAG_SLASHED) == 0) {
            bytes32 rootId = _rootOf[deviceId];
            if (rootId != deviceId && (uint32(_packedState[rootId]) & FLAG_SLASHED) != 0) {
                cfg = (cfg & ~FLAG_ACTIVE) | FLAG_SLASHED;
            }
        }
        state.head96               = bytes12(bytes32(packed));
        state.epoch                = uint40((packed >> 120) & 0xFFFFFFFFFF);
        state.cumulativeGaps       = uint48((packed >> 72) & 0xFFFFFFFFFFFF);
        state.cumulativeExcursions = uint40((packed >> 32) & 0xFFFFFFFFFF);
        state.cfg                  = cfg;
    }

    /// @inheritdoc IDESTA
    function rootOf(bytes32 deviceId) external view returns (bytes32) {
        return _rootOf[deviceId];
    }

    /// @inheritdoc IDESTA
    function predecessorOf(bytes32 deviceId) external view returns (bytes32) {
        return _predecessor[deviceId];
    }

    /// @inheritdoc IDESTA
    function successorOf(bytes32 deviceId) external view returns (bytes32) {
        return _successor[deviceId];
    }

    /// @inheritdoc IDESTA
    function adminOf(bytes32 deviceId) external view returns (address) {
        bytes32 rootId = _rootOf[deviceId];
        return rootId == bytes32(0) ? address(0) : _admin[rootId];
    }

    /// @inheritdoc IDESTA
    function relayerOf(bytes32 deviceId) external view returns (address) {
        bytes32 rootId = _rootOf[deviceId];
        return rootId == bytes32(0) ? address(0) : _relayer[rootId];
    }

    /// @inheritdoc IDESTA
    function isLineageSlashed(bytes32 deviceId) external view returns (bool) {
        bytes32 rootId = _rootOf[deviceId];
        if (rootId == bytes32(0)) return false;
        return (uint32(_packedState[rootId]) & FLAG_SLASHED) != 0;
    }

    /// @inheritdoc IDESTA
    function slashedBy(bytes32 deviceId) external view returns (address) {
        bytes32 rootId = _rootOf[deviceId];
        return rootId == bytes32(0) ? address(0) : _slashedBy[rootId];
    }

    /// @inheritdoc IDESTA
    function isKeyRegistered(uint8 alg, bytes calldata pkEncoded) external view returns (bool) {
        return _registeredKeys[keccak256(abi.encodePacked(alg, pkEncoded))];
    }

    /// @inheritdoc IDESTA
    function domainSeparator() public view returns (bytes32) {
        return block.chainid == _cachedChainId
            ? _cachedDomainSeparator
            : _buildDomainSeparator(block.chainid);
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
        if (proof.length > MAX_LOG2_WINDOW) return false;
        if (slotIdx >= (uint256(1) << proof.length)) return false;
        bytes32 leaf = keccak256(abi.encodePacked(uint8(0x00), epoch, slotIdx, salt, sampleHash));
        return _verifyPositionalProof(merkleRoot, leaf, slotIdx, proof);
    }

    /// @inheritdoc IDESTA
    function verifyGapSentinel(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        uint8 reasonCode,
        bytes32[] calldata proof
    ) external pure returns (bool) {
        if (proof.length > MAX_LOG2_WINDOW) return false;
        if (slotIdx >= (uint256(1) << proof.length)) return false;
        bytes32 leaf = keccak256(abi.encodePacked(uint8(0x02), epoch, slotIdx, reasonCode));
        return _verifyPositionalProof(merkleRoot, leaf, slotIdx, proof);
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    function _buildDomainSeparator(uint256 cid) internal view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, cid, address(this))
        );
    }

    function _hashTypedData(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _structHash(EpochAttestation calldata att) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                EPOCH_ATTESTATION_TYPEHASH,
                att.deviceId,
                att.epoch,
                att.stateHead,
                att.merkleRoot,
                att.bitmaskHash,
                att.gapCount,
                att.excursionCount,
                att.daMode,
                att.daCommitment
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

    function _buildCfg(
        uint8 alg,
        uint8 log2Window,
        bool rehashSha256,
        uint8 rotDepth
    ) internal pure returns (uint32) {
        uint32 cfg = FLAG_ACTIVE | (uint32(log2Window) << 8) | (uint32(alg) << 16) | (uint32(rotDepth) << 24);
        if (rehashSha256) {
            if (alg != ALG_SECP256R1) revert InvalidSchemeOrKey(alg);
            cfg |= FLAG_REHASH_SHA256;
        }
        return cfg;
    }

    function _packState(
        bytes12 head96,
        uint40 epoch,
        uint48 cumulativeGaps,
        uint40 cumulativeExcursions,
        uint32 cfg
    ) internal pure returns (uint256) {
        return (uint256(uint96(head96)) << 160)
            | (uint256(epoch) << 120)
            | (uint256(cumulativeGaps) << 72)
            | (uint256(cumulativeExcursions) << 32)
            | uint256(cfg);
    }

    function _validateAndStoreKey(
        bytes32 deviceId,
        uint8 alg,
        bytes calldata pkEncoded
    ) internal {
        if (alg == ALG_SECP256K1) {
            if (pkEncoded.length != 20) revert InvalidSchemeOrKey(alg);
            address signer = address(bytes20(pkEncoded));
            if (signer == address(0)) revert InvalidSchemeOrKey(alg);
            _enforceUniqueKey(alg, pkEncoded);
            _keyAddr[deviceId] = signer;
            return;
        }
        if (alg == ALG_SECP256R1) {
            if (pkEncoded.length != 64) revert InvalidSchemeOrKey(alg);
            uint256 qx = uint256(bytes32(pkEncoded[0:32]));
            uint256 qy = uint256(bytes32(pkEncoded[32:64]));
            if (!_isOnP256Curve(qx, qy)) revert InvalidSchemeOrKey(alg);
            _enforceUniqueKey(alg, pkEncoded);
            _p256Qx[deviceId] = qx;
            _p256Qy[deviceId] = qy;
            return;
        }
        if (alg == ALG_ERC1271) {
            if (pkEncoded.length != 20) revert InvalidSchemeOrKey(alg);
            address gw = address(bytes20(pkEncoded));
            if (gw == address(0) || gw.code.length == 0) revert InvalidSchemeOrKey(alg);
            _enforceUniqueKey(alg, pkEncoded);
            _keyAddr[deviceId] = gw;
            return;
        }
        revert InvalidSchemeOrKey(alg);
    }

    function _enforceUniqueKey(uint8 alg, bytes calldata pkEncoded) internal {
        bytes32 keyHash = keccak256(abi.encodePacked(alg, pkEncoded));
        if (_registeredKeys[keyHash]) revert KeyAlreadyRegistered(keyHash);
        _registeredKeys[keyHash] = true;
    }

    function _isOnP256Curve(uint256 qx, uint256 qy) internal pure returns (bool) {
        if (qx >= R1_P || qy >= R1_P) return false;
        if (qx == 0 && qy == 0) return false;
        uint256 lhs = mulmod(qy, qy, R1_P);
        uint256 x2  = mulmod(qx, qx, R1_P);
        uint256 x3  = mulmod(x2, qx, R1_P);
        uint256 threeX = mulmod(3, qx, R1_P);
        uint256 rhs = addmod(addmod(x3, R1_P - threeX, R1_P), R1_B, R1_P);
        return lhs == rhs;
    }

    function _resolveDA(
        bytes32 deviceId,
        uint64 epoch,
        uint8 daMode,
        bytes32 daCommitment,
        bytes calldata daAux
    ) internal returns (bytes32 resolved) {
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
            if (daAux.length != 1 && daAux.length != 5) {
                revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            }
            if (daCommitment == bytes32(0)) {
                bytes32 rootId = _rootOf[deviceId];
                address auth = _relayer[rootId];
                if (auth == address(0)) auth = _admin[rootId];
                if (auth == address(0) || msg.sender != auth) revert Unauthorized();
            }
            uint8 blobIdx = uint8(daAux[0]);
            bytes32 vB = blobhash(blobIdx);
            if (vB == bytes32(0)) {
                revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
            }
            if (daCommitment != bytes32(0) && vB != daCommitment) {
                revert InvalidDACommitment(daMode, daCommitment, vB);
            }
            uint32 blobOffset = daAux.length == 5 ? uint32(bytes4(daAux[1:5])) : 0;
            emit BlobAttached(deviceId, epoch, vB, blobOffset);
            return vB;
        }
        revert InvalidDACommitment(daMode, daCommitment, bytes32(0));
    }

    function _verifySig(
        bytes32 devId,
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
            return rec != address(0) && rec == _keyAddr[devId];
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
            uint256 qx = _p256Qx[devId];
            uint256 qy = _p256Qy[devId];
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
            address gw = _keyAddr[devId];
            bytes memory callData = abi.encodeWithSelector(ERC1271_MAGIC, digest, sig);
            assembly ("memory-safe") {
                mstore(0x00, 0)
                let callOk := staticcall(100000, gw, add(callData, 0x20), mload(callData), 0x00, 0x20)
                ok := and(
                    callOk,
                    and(
                        eq(returndatasize(), 0x20),
                        eq(mload(0x00), 0x1626ba7e00000000000000000000000000000000000000000000000000000000)
                    )
                )
            }
            return ok;
        }
        return false;
    }

    function _verifyPositionalProof(
        bytes32 root,
        bytes32 leaf,
        uint16 slotIdx,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        bytes32 computed = leaf;
        uint256 d = proof.length;
        for (uint256 r; r < d; ++r) {
            bytes32 sib = proof[r];
            if (((slotIdx >> r) & 1) == 0) {
                computed = keccak256(abi.encodePacked(uint8(0x01), computed, sib));
            } else {
                computed = keccak256(abi.encodePacked(uint8(0x01), sib, computed));
            }
        }
        return computed == root;
    }

    function _popcountSWAR(bytes calldata bm) internal pure returns (uint256 ones) {
        assembly ("memory-safe") {
            let len := bm.length
            let ptr := bm.offset
            let fullBytes := and(len, not(31))
            let m1  := 0x5555555555555555555555555555555555555555555555555555555555555555
            let m2  := 0x3333333333333333333333333333333333333333333333333333333333333333
            let m4  := 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f
            let m8  := 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff
            let h16 := 0x0001000100010001000100010001000100010001000100010001000100010001

            for { let off := 0 } lt(off, fullBytes) { off := add(off, 32) } {
                let x := calldataload(add(ptr, off))
                x := sub(x, and(shr(1, x), m1))
                x := add(and(x, m2), and(shr(2, x), m2))
                x := and(add(x, shr(4, x)), m4)
                x := add(and(x, m8), and(shr(8, x), m8))
                ones := add(ones, shr(240, mul(x, h16)))
            }

            let rem := and(len, 31)
            if rem {
                let shiftBits := shl(3, sub(32, rem))
                let x := shl(shiftBits, shr(shiftBits, calldataload(add(ptr, fullBytes))))
                x := sub(x, and(shr(1, x), m1))
                x := add(and(x, m2), and(shr(2, x), m2))
                x := and(add(x, shr(4, x)), m4)
                x := add(and(x, m8), and(shr(8, x), m8))
                ones := add(ones, shr(240, mul(x, h16)))
            }
        }
    }

    function _slashLineage(
        bytes32 rootId,
        bytes32 culpritId,
        uint64 epoch,
        uint8 fraudType
    ) internal {
        uint256 rootPacked = _packedState[rootId];
        if ((uint32(rootPacked) & FLAG_SLASHED) != 0) revert DeviceInactive(culpritId);

        // O(1) lineage freeze: mark root (canonical lineage flag) and current active tip (if rotated).
        uint32 slashedRootCfg = (uint32(rootPacked) & ~FLAG_ACTIVE) | FLAG_SLASHED;
        _packedState[rootId] = (rootPacked & ~uint256(0xFFFFFFFF)) | uint256(slashedRootCfg);

        bytes32 tip = _activeTip[rootId];
        if (tip != bytes32(0) && tip != rootId) {
            uint256 tipPacked = _packedState[tip];
            uint32 slashedTipCfg = (uint32(tipPacked) & ~FLAG_ACTIVE) | FLAG_SLASHED;
            _packedState[tip] = (tipPacked & ~uint256(0xFFFFFFFF)) | uint256(slashedTipCfg);
        }

        _slashedBy[rootId] = msg.sender;

        emit DeviceSlashed(rootId, culpritId, epoch, fraudType, msg.sender);

        address adm = _admin[rootId];
        if (adm.code.length > 0) {
            (bool hookOk, ) = adm.call{gas: 150_000}(
                abi.encodeWithSelector(
                    IDESTASlashHook.onDeviceSlashed.selector,
                    rootId,
                    culpritId,
                    epoch,
                    fraudType,
                    msg.sender
                )
            );
            if (!hookOk) {
                emit SlashHookFailed(rootId, adm);
            }
        }
    }
}
