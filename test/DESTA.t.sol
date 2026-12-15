// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {IDESTA} from "../src/interfaces/IDESTA.sol";
import {DESTA} from "../src/DESTA.sol";
import {DESTAEASResolver} from "../src/adapters/DESTAEASResolver.sol";

/// @notice Minimal 2-of-3 secp256k1 ERC-1271 smart gateway used for Mode 0x03 benchmarks & tests.
contract MockERC1271Gateway {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    address public immutable owner0;
    address public immutable owner1;
    address public immutable owner2;

    constructor(address _o0, address _o1, address _o2) {
        owner0 = _o0;
        owner1 = _o1;
        owner2 = _o2;
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 130) return 0xffffffff;
        address rec0 = _recover(hash, sig[0:65]);
        address rec1 = _recover(hash, sig[65:130]);
        if (rec0 == address(0) || rec1 == address(0) || rec0 == rec1) return 0xffffffff;
        if (_isOwner(rec0) && _isOwner(rec1)) return MAGIC;
        return 0xffffffff;
    }

    function _isOwner(address a) internal view returns (bool) {
        return a == owner0 || a == owner1 || a == owner2;
    }

    function _recover(bytes32 hash, bytes calldata s) internal pure returns (address) {
        bytes32 r = bytes32(s[0:32]);
        bytes32 sv = bytes32(s[32:64]);
        uint8 v = uint8(s[64]);
        return ecrecover(hash, v, r, sv);
    }
}

/// @title DESTATest — Conformance, Adversarial (A1-A4), Fuzz & Gas Suite for IDESTA
contract DESTATest is Test {
    // Curve subgroup orders & canonical half-orders
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    // Deterministic private keys (born-clean test seeds)
    uint256 internal constant PK_K1     = 0xA11CE01;
    uint256 internal constant PK_R1     = 0xB0B0002;
    uint256 internal constant PK_R1_NEW = 0xB0B0003;
    uint256 internal constant PK_GW0    = 0xC001001;
    uint256 internal constant PK_GW1    = 0xC001002;
    uint256 internal constant PK_GW2    = 0xC001003;

    DESTA internal desta;
    DESTAEASResolver internal resolver;
    MockERC1271Gateway internal gateway;

    address internal admin = makeAddr("admin");
    address internal eas   = makeAddr("eas");
    address internal watchtower = makeAddr("watchtower");

    function setUp() public {
        desta = new DESTA();
        resolver = new DESTAEASResolver(desta, eas, 9900); // 99.00% SLA floor
        gateway = new MockERC1271Gateway(
            vm.addr(PK_GW0),
            vm.addr(PK_GW1),
            vm.addr(PK_GW2)
        );
    }

    // =========================================================================
    // Group 1: Registration & Curve Validation
    // =========================================================================

    function test_RegisterAllThreeModes() public {
        bytes32 idK1 = _registerK1(11, bytes32(uint256(1)));
        bytes32 idR1 = _registerR1(PK_R1, 11, false, bytes32(uint256(2)));
        bytes32 idGw = _registerERC1271(11, bytes32(uint256(3)));

        IDESTA.PackedState memory sK1 = desta.getDeviceState(idK1);
        IDESTA.PackedState memory sR1 = desta.getDeviceState(idR1);
        IDESTA.PackedState memory sGw = desta.getDeviceState(idGw);

        assertEq(sK1.head96, bytes12(_genesisHead(idK1)));
        assertEq(sR1.head96, bytes12(_genesisHead(idR1)));
        assertEq(sGw.head96, bytes12(_genesisHead(idGw)));

        assertEq(uint8(sK1.cfg >> 16), 0x01);
        assertEq(uint8(sR1.cfg >> 16), 0x02);
        assertEq(uint8(sGw.cfg >> 16), 0x03);
        assertEq((sR1.cfg >> 8) & 0x1f, 11);
        assertEq(sR1.cfg & 0x02, 0x02); // FLAG_ACTIVE
    }

    function test_RevertWhen_InvalidRegistrationInputs() public {
        // Off-curve P-256 point (x=1, y=2)
        bytes memory badP256 = abi.encodePacked(uint256(1), uint256(2));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x02)));
        desta.registerDevice(0x02, 11, false, badP256, bytes32(0), admin);

        // Point at infinity (0, 0)
        bytes memory zeroP256 = abi.encodePacked(uint256(0), uint256(0));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x02)));
        desta.registerDevice(0x02, 11, false, zeroP256, bytes32(0), admin);

        // EOA address for ERC-1271 (code.length == 0)
        bytes memory eoaEnc = abi.encodePacked(admin);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x03)));
        desta.registerDevice(0x03, 11, false, eoaEnc, bytes32(0), admin);

        // Window exponent > 16
        bytes memory k1Enc = abi.encodePacked(vm.addr(PK_K1));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidWindowExponent.selector, uint8(17)));
        desta.registerDevice(0x01, 17, false, k1Enc, bytes32(0), admin);

        // Duplicate registration
        bytes32 id = _registerR1(PK_R1, 11, false, bytes32(uint256(99)));
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1);
        bytes memory p256Enc = abi.encodePacked(qx, qy);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.DeviceAlreadyRegistered.selector, id));
        desta.registerDevice(0x02, 11, false, p256Enc, bytes32(uint256(99)), admin);
    }

    // =========================================================================
    // Group 2: Steady-State Anchoring Across Modes & Batch Catch-Up (Gas Targets)
    // =========================================================================

    function test_AnchorEpoch_Secp256k1_Mode01() public {
        bytes32 devId = _registerK1(11, bytes32("K1-BENCH"));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("R1"), keccak256("B1"), 4, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signK1(PK_K1, _attDigest(att));

        desta.anchorEpoch(att, h0, sig, "");

        IDESTA.PackedState memory st = desta.getDeviceState(devId);
        assertEq(st.epoch, 1);
        assertEq(st.cumulativeGaps, 4);
        assertEq(st.head96, bytes12(att.stateHead));
    }

    function test_AnchorEpoch_Secp256r1_EIP7951_Mode02() public {
        bytes32 devId = _registerR1(PK_R1, 11, false, bytes32("R1-BENCH"));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("R1"), keccak256("B1"), 7, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);

        desta.anchorEpoch(att, h0, sig, "");

        IDESTA.PackedState memory st = desta.getDeviceState(devId);
        assertEq(st.epoch, 1);
        assertEq(st.cumulativeGaps, 7);
        assertEq(st.head96, bytes12(att.stateHead));
    }

    function test_AnchorEpoch_Secp256r1_Sha256Rehash_Mode02() public {
        bytes32 devId = _registerR1(PK_R1, 11, true, bytes32("R1-SHA256"));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("R1"), keccak256("B1"), 2, 0x00, bytes32(0)
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), true);

        desta.anchorEpoch(att, h0, sig, "");

        assertEq(desta.getDeviceState(devId).epoch, 1);
    }

    function test_AnchorEpoch_ERC1271_Mode03() public {
        bytes32 devId = _registerERC1271(11, bytes32("GW-BENCH"));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("R1"), keccak256("B1"), 0, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signERC1271(PK_GW0, PK_GW1, _attDigest(att));

        desta.anchorEpoch(att, h0, sig, "");

        assertEq(desta.getDeviceState(devId).epoch, 1);
    }

    function test_AnchorEpochBatch_16Epochs_Secp256r1() public {
        bytes32 devId = _registerR1(PK_R1, 11, false, bytes32("R1-BATCH16"));
        bytes32 initialPrev = _genesisHead(devId);

        uint256 m = 16;
        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](m);
        bytes[] memory sigs = new bytes[](m);
        bytes[] memory daAuxs = new bytes[](m);

        bytes32 rolling = initialPrev;
        uint64 expectedGaps = 0;

        for (uint256 i = 0; i < m; i++) {
            uint64 ep = uint64(i + 1);
            uint32 g = uint32(i % 5);
            expectedGaps += g;

            atts[i] = _buildAtt(
                devId,
                ep,
                rolling,
                keccak256(abi.encode("R", ep)),
                keccak256(abi.encode("B", ep)),
                g,
                0x02,
                keccak256(abi.encode("CID", ep))
            );
            sigs[i] = _signP256(PK_R1, _attDigest(atts[i]), false);
            daAuxs[i] = "";
            rolling = atts[i].stateHead;
        }

        desta.anchorEpochBatch(atts, initialPrev, sigs, daAuxs);

        IDESTA.PackedState memory st = desta.getDeviceState(devId);
        assertEq(st.epoch, 16);
        assertEq(st.cumulativeGaps, expectedGaps);
        assertEq(st.head96, bytes12(rolling));
    }

    // =========================================================================
    // Group 3: Data-Availability Modes (0x00, 0x01, 0x02, 0x03 EIP-4844)
    // =========================================================================

    function test_DA_AllFourModes() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("DA-TEST"));
        bytes32 prev = _genesisHead(devId);

        // Epoch 1: Mode 0x00 (None)
        IDESTA.EpochAttestation memory a1 = _buildAtt(
            devId, 1, prev, keccak256("R1"), keccak256("B1"), 0, 0x00, bytes32(0)
        );
        bytes memory s1 = _signP256(PK_R1, _attDigest(a1), false);
        desta.anchorEpoch(a1, prev, s1, "");
        prev = a1.stateHead;

        // Epoch 2: Mode 0x01 (Inline Calldata)
        bytes memory payload = hex"cafebabe00112233445566778899aabbccddeeff";
        bytes32 payloadHash = keccak256(payload);
        IDESTA.EpochAttestation memory a2 = _buildAtt(
            devId, 2, prev, keccak256("R2"), keccak256("B2"), 1, 0x01, payloadHash
        );
        bytes memory s2 = _signP256(PK_R1, _attDigest(a2), false);

        // Tampered payload reverts InvalidDACommitment
        bytes32 badHash = keccak256(hex"dead");
        vm.expectRevert(
            abi.encodeWithSelector(
                IDESTA.InvalidDACommitment.selector, uint8(0x01), payloadHash, badHash
            )
        );
        desta.anchorEpoch(a2, prev, s2, hex"dead");

        desta.anchorEpoch(a2, prev, s2, payload);
        prev = a2.stateHead;

        // Epoch 3: Mode 0x02 (CIDv1)
        IDESTA.EpochAttestation memory a3 = _buildAtt(
            devId, 3, prev, keccak256("R3"), keccak256("B3"), 0, 0x02, keccak256("ipfs-cidv1")
        );
        bytes memory s3 = _signP256(PK_R1, _attDigest(a3), false);
        desta.anchorEpoch(a3, prev, s3, "");
        prev = a3.stateHead;

        // Epoch 4: Mode 0x03 (EIP-4844 Late-Bound Blob via vm.blobhashes)
        bytes32 versionedBlobHash = bytes32(
            (uint256(0x01) << 248) | (uint256(keccak256("DESTA-BLOB-0")) & ((uint256(1) << 248) - 1))
        );
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = versionedBlobHash;
        vm.blobhashes(hashes);

        // Late-bound: daCommitment == bytes32(0), resolved against blobhash(0)
        IDESTA.EpochAttestation memory a4 = _buildAtt(
            devId, 4, prev, keccak256("R4"), keccak256("B4"), 0, 0x03, bytes32(0)
        );
        bytes memory s4 = _signP256(PK_R1, _attDigest(a4), false);
        bytes memory daAux4 = abi.encodePacked(uint8(0), uint32(1024)); // blobIdx=0, offset=1024

        vm.expectEmit(true, true, false, true);
        emit IDESTA.EpochAnchored(
            devId, 4, a4.stateHead, a4.merkleRoot, a4.bitmaskHash, 0, 0x03, versionedBlobHash
        );
        desta.anchorEpoch(a4, prev, s4, daAux4);
    }

    // =========================================================================
    // Group 4: Worked Adversarial Cold-Chain Test Case (N=4, Bitmask 0xB0)
    // =========================================================================

    function test_WorkedCase_ColdChainExcursionCulling_N4() public {
        // N = 4 (log2Window = 2):
        //   slot 0: 4.10 C (nominal, present, B[0]=1)
        //   slot 1: GAP    (RF fade, reason=0x01, B[1]=0)
        //   slot 2: 7.80 C (SLA EXCURSION > 5.0 C, present, B[2]=1)
        //   slot 3: 4.20 C (nominal, present, B[3]=1)
        // Packed MSB-first bitmask: 1011_0000 = 0xB0, gapCount = 1
        bytes32 devId = _registerR1(PK_R1, 2, false, bytes32("COLDCHAIN-UNIT-01"));
        bytes32 h0 = _genesisHead(devId);

        bytes16 salt0 = bytes16(keccak256("salt-0"));
        bytes16 salt2 = bytes16(keccak256("salt-2"));
        bytes16 salt3 = bytes16(keccak256("salt-3"));

        bytes32 sampleHash0 = keccak256("temp_c=4.10;ts=1735689600");
        bytes32 sampleHash2 = keccak256("temp_c=7.80;ts=1735689602"); // Excursion!
        bytes32 sampleHash3 = keccak256("temp_c=4.20;ts=1735689603");

        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = _leafPresent(1, 0, salt0, sampleHash0);
        leaves[1] = _leafGap(1, 1, 0x01);
        leaves[2] = _leafPresent(1, 2, salt2, sampleHash2);
        leaves[3] = _leafPresent(1, 3, salt3, sampleHash3);

        bytes32 rootFull = _merkleRootFull(leaves);
        bytes32 rootStream = _merkleRootStreaming(leaves, 2);
        assertEq(rootStream, rootFull, "Streaming frontier root must equal full tree root");

        bytes memory bitmask = hex"b0";
        bytes32 bitmaskHash = keccak256(bitmask);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, rootStream, bitmaskHash, 1, 0x02, keccak256("cid-ep1")
        );
        bytes32 digest = _attDigest(att);
        bytes memory sig = _signP256(PK_R1, digest, false);

        // --- A1 Attack Attempt 1: Gateway alters gapCount (1 -> 2) to hide excursion ---
        // Construct an independent struct instance (no memory reference aliasing)
        IDESTA.EpochAttestation memory culled = _buildAtt(
            devId, 1, h0, rootStream, bitmaskHash, 2, 0x02, keccak256("cid-ep1")
        );
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(culled, h0, sig, "");

        // --- Honest Epoch 1 Anchor Succeeds ---
        desta.anchorEpoch(att, h0, sig, "");
        assertEq(desta.getDeviceState(devId).cumulativeGaps, 1);

        // --- Auditor Verifies Excursion at Slot 2 & Genuine Gap at Slot 1 ---
        bytes32[] memory proof2 = _merkleProof(leaves, 2);
        bytes32[] memory proof1 = _merkleProof(leaves, 1);

        assertTrue(desta.verifySampleInclusion(rootStream, 1, 2, salt2, sampleHash2, proof2));
        assertTrue(desta.verifyGapSentinel(rootStream, 1, 1, 0x01, proof1));

        // --- A1 Attack Attempt 2: Gateway tries to pass Slot 2 off as a 0x02 Gap Sentinel ---
        assertFalse(desta.verifyGapSentinel(rootStream, 1, 2, 0x01, proof2));
        // --- Cross-slot proof transplant fails ---
        assertFalse(desta.verifySampleInclusion(rootStream, 1, 0, salt2, sampleHash2, proof2));

        // Log exact canonical vector for reproducibility
        console2.log("=== WORKED COLD-CHAIN TEST VECTOR (N=4, B=0xB0) ===");
        console2.logBytes32(devId);
        console2.logBytes32(rootStream);
        console2.logBytes32(bitmaskHash);
        console2.logBytes32(att.stateHead);
        console2.logBytes32(digest);
    }

    // =========================================================================
    // Group 5: Attack Suites A1-A4 (Theorems 1-3)
    // =========================================================================

    function test_A1_A2_MonotonicityChainLinkCrossChainAndMalleability() public {
        uint256 origChainId = block.chainid;
        bytes32 devK1 = _registerK1(11, bytes32("A2-K1"));
        bytes32 devR1 = _registerR1(PK_R1, 11, false, bytes32("A2-R1"));
        bytes32 h0K1 = _genesisHead(devK1);
        bytes32 h0R1 = _genesisHead(devR1);

        // Anchor Epoch 1 on R1
        IDESTA.EpochAttestation memory a1 = _buildAtt(
            devR1, 1, h0R1, keccak256("R1"), keccak256("B1"), 0, 0x00, bytes32(0)
        );
        bytes memory sigA1 = _signP256(PK_R1, _attDigest(a1), false);
        desta.anchorEpoch(a1, h0R1, sigA1, "");

        // 1. Epoch skip (1 -> 3) reverts InvalidEpochSequence
        IDESTA.EpochAttestation memory aSkip = _buildAtt(
            devR1, 3, a1.stateHead, keccak256("R3"), keccak256("B3"), 0, 0x00, bytes32(0)
        );
        bytes memory sigSkip = _signP256(PK_R1, _attDigest(aSkip), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidEpochSequence.selector, uint64(2), uint64(3)));
        desta.anchorEpoch(aSkip, a1.stateHead, sigSkip, "");

        // 2. Wrong prevStateHead reverts InvalidChainLink
        bytes32 fakePrev = keccak256("WRONG_HEAD");
        IDESTA.EpochAttestation memory a2 = _buildAtt(
            devR1, 2, a1.stateHead, keccak256("R2"), keccak256("B2"), 0, 0x00, bytes32(0)
        );
        bytes memory lowSigR1 = _signP256(PK_R1, _attDigest(a2), false);
        vm.expectRevert(
            abi.encodeWithSelector(IDESTA.InvalidChainLink.selector, bytes12(a1.stateHead), bytes12(fakePrev))
        );
        desta.anchorEpoch(a2, fakePrev, lowSigR1, "");

        // 3. Gap count > N (2049 > 2048) reverts InvalidGapCount
        IDESTA.EpochAttestation memory aBadGap = _buildAtt(
            devR1, 2, a1.stateHead, keccak256("R2"), keccak256("B2"), 2049, 0x00, bytes32(0)
        );
        bytes memory sigBadGap = _signP256(PK_R1, _attDigest(aBadGap), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidGapCount.selector, uint32(2049), uint32(2048)));
        desta.anchorEpoch(aBadGap, a1.stateHead, sigBadGap, "");

        // 4. High-s ECDSA malleability rejected on secp256r1
        bytes32 r1;
        uint256 s1;
        assembly {
            r1 := mload(add(lowSigR1, 0x20))
            s1 := mload(add(lowSigR1, 0x40))
        }
        bytes memory highSigR1 = abi.encodePacked(r1, bytes32(R1_N - s1));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devR1, uint8(0x02)));
        desta.anchorEpoch(a2, a1.stateHead, highSigR1, "");

        // 5. High-s ECDSA malleability rejected on secp256k1
        IDESTA.EpochAttestation memory k1Att = _buildAtt(
            devK1, 1, h0K1, keccak256("KR1"), keccak256("KB1"), 0, 0x00, bytes32(0)
        );
        bytes memory lowSigK1 = _signK1(PK_K1, _attDigest(k1Att));
        bytes32 rk;
        uint256 sk;
        uint8 vk;
        assembly {
            rk := mload(add(lowSigK1, 0x20))
            sk := mload(add(lowSigK1, 0x40))
            vk := byte(0, mload(add(lowSigK1, 0x60)))
        }
        uint8 flippedV = vk == 27 ? 28 : 27;
        bytes memory highSigK1 = abi.encodePacked(rk, bytes32(K1_N - sk), flippedV);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devK1, uint8(0x01)));
        desta.anchorEpoch(k1Att, h0K1, highSigK1, "");

        // 6. Cross-chain replay (hard fork / L2 chainId change) rejected
        vm.chainId(10); // Optimism / contentious fork chainId
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devR1, uint8(0x02)));
        desta.anchorEpoch(a2, a1.stateHead, lowSigR1, "");
        vm.chainId(origChainId);
    }

    function test_A4_EquivocationConviction_And_BenignResignNonSlashable() public {
        // Test benign re-signing (distinct signatures on identical payload) using 2-of-3 ERC-1271
        bytes32 devGw = _registerERC1271(8, bytes32("NONSLASH-GW"));
        bytes32 h0Gw = _genesisHead(devGw);
        IDESTA.EpochAttestation memory attSame = _buildAtt(
            devGw, 1, h0Gw, keccak256("R1"), keccak256("B1"), 0, 0x00, bytes32(0)
        );
        bytes32 gwDigest = _attDigest(attSame);
        bytes memory sigPair01 = _signERC1271(PK_GW0, PK_GW1, gwDigest);
        bytes memory sigPair12 = _signERC1271(PK_GW1, PK_GW2, gwDigest);
        assertTrue(keccak256(sigPair01) != keccak256(sigPair12));

        // Benign re-sign MUST revert FraudProofInvalid (Theorem 3 Part 2)
        vm.expectRevert(IDESTA.FraudProofInvalid.selector);
        desta.challengeEquivocation(attSame, sigPair01, attSame, sigPair12);

        // Malicious split-view on secp256r1 (same epoch=1, distinct merkleRoot -> xiA != xiB)
        bytes32 devR1 = _registerR1(PK_R1, 8, false, bytes32("EQUIV-R1"));
        bytes32 h0R1 = _genesisHead(devR1);

        IDESTA.EpochAttestation memory viewA = _buildAtt(
            devR1, 1, h0R1, keccak256("VIEW_A"), keccak256("B1"), 0, 0x00, bytes32(0)
        );
        IDESTA.EpochAttestation memory viewB = _buildAtt(
            devR1, 1, h0R1, keccak256("VIEW_B"), keccak256("B1"), 0, 0x00, bytes32(0)
        );

        bytes memory sigA = _signP256(PK_R1, _attDigest(viewA), false);
        bytes memory sigB = _signP256(PK_R1, _attDigest(viewB), false);

        vm.prank(watchtower);
        vm.expectEmit(true, true, true, true);
        emit IDESTA.DeviceSlashed(devR1, 1, 0x01, watchtower);
        desta.challengeEquivocation(viewA, sigA, viewB, sigB);

        IDESTA.PackedState memory st = desta.getDeviceState(devR1);
        assertEq(st.cfg & 0x02, 0);    // active cleared
        assertEq(st.cfg & 0x08, 0x08); // slashed set

        // Slashed device permanently blocked from anchoring
        vm.expectRevert(abi.encodeWithSelector(IDESTA.DeviceInactive.selector, devR1));
        desta.anchorEpoch(viewA, h0R1, sigA, "");
    }

    function test_A4_BitmaskFraud_Popcount_Padding_And_TagContradiction() public {
        // --- Case 1: Popcount mismatch (N=4, B=0xB0 has 1 gap, corrupt signer claims gapCount=0) ---
        bytes32 dev1 = _registerR1(PK_R1, 2, false, bytes32("BM-POPCOUNT"));
        bytes memory bm1 = hex"b0";
        IDESTA.EpochAttestation memory badPop = _buildAtt(
            dev1, 1, _genesisHead(dev1), keccak256("R"), keccak256(bm1), 0, 0x00, bytes32(0)
        );
        bytes memory sig1 = _signP256(PK_R1, _attDigest(badPop), false);

        vm.prank(watchtower);
        vm.expectEmit(true, true, true, true);
        emit IDESTA.DeviceSlashed(dev1, 1, 0x02, watchtower);
        desta.challengeBitmaskFraud(badPop, sig1, bm1, 0, "", new bytes32[](0));

        // --- Case 2: Non-zero trailing padding bits for N=4 (B=0xB1) ---
        bytes32 devPad = _registerR1(PK_R1, 2, false, bytes32("BM-PADDING"));
        bytes memory bmPad = hex"b1"; // trailing bit 0 set illegally
        IDESTA.EpochAttestation memory badPad = _buildAtt(
            devPad, 1, _genesisHead(devPad), keccak256("R"), keccak256(bmPad), 1, 0x00, bytes32(0)
        );
        bytes memory sigPad = _signP256(PK_R1, _attDigest(badPad), false);
        desta.challengeBitmaskFraud(badPad, sigPad, bmPad, 0, "", new bytes32[](0));
        assertEq(desta.getDeviceState(devPad).cfg & 0x08, 0x08);

        // --- Case 3: Leaf-tag contradiction (0x02 gap sentinel at slot 2 where B[2] == 1) ---
        bytes32 devTag = _registerR1(PK_R1, 2, false, bytes32("BM-TAG"));
        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = _leafPresent(1, 0, bytes16(uint128(1)), keccak256("x0"));
        leaves[1] = _leafGap(1, 1, 0x01);
        leaves[2] = _leafGap(1, 2, 0x02); // Corrupt: gap leaf at slot 2, but bitmask 0xB0 says present!
        leaves[3] = _leafPresent(1, 3, bytes16(uint128(4)), keccak256("x3"));
        bytes32 root = _merkleRootFull(leaves);

        IDESTA.EpochAttestation memory badTag = _buildAtt(
            devTag, 1, _genesisHead(devTag), root, keccak256(hex"b0"), 1, 0x00, bytes32(0)
        );
        bytes memory sigTag = _signP256(PK_R1, _attDigest(badTag), false);
        bytes32[] memory proof1 = _merkleProof(leaves, 1);
        bytes32[] memory proof2 = _merkleProof(leaves, 2);

        // Honest slot 1 (bit=0, gap leaf) MUST NOT slash
        vm.expectRevert(IDESTA.FraudProofInvalid.selector);
        desta.challengeBitmaskFraud(badTag, sigTag, hex"b0", 1, abi.encodePacked(uint8(0x01)), proof1);

        // Contradicted slot 2 (bit=1, gap leaf) CONVICTS with fraudType = 0x03
        vm.prank(watchtower);
        vm.expectEmit(true, true, true, true);
        emit IDESTA.DeviceSlashed(devTag, 1, 0x03, watchtower);
        desta.challengeBitmaskFraud(badTag, sigTag, hex"b0", 2, abi.encodePacked(uint8(0x02)), proof2);
        assertEq(desta.getDeviceState(devTag).cfg & 0x08, 0x08);
    }


    function test_A4_BitmaskFraud_SWAR_AllOnesAndWindowSizes() public {
        // Verify branchless 256-bit SWAR popcount across sub-word (d=3,7) & multi-word (d=8,11)
        // including the all-0xFF (256 bits/word) overflow boundary.
        uint8[4] memory dims = [uint8(3), uint8(7), uint8(8), uint8(11)];
        for (uint256 k = 0; k < dims.length; k++) {
            uint8 d = dims[k];
            uint32 n = uint32(1) << d;
            uint256 byteLen = n >> 3;

            bytes memory allOnes = new bytes(byteLen);
            for (uint256 i = 0; i < byteLen; i++) allOnes[i] = 0xff;

            bytes32 devHonest = _registerR1(PK_R1, d, false, keccak256(abi.encode("SWAR-H", d)));
            IDESTA.EpochAttestation memory honestAtt = _buildAtt(
                devHonest, 1, _genesisHead(devHonest), keccak256("R"), keccak256(allOnes), 0, 0x00, bytes32(0)
            );
            bytes memory honestSig = _signP256(PK_R1, _attDigest(honestAtt), false);

            // Honest 0-gap all-1s bitmask MUST NOT slash
            vm.expectRevert(IDESTA.FraudProofInvalid.selector);
            desta.challengeBitmaskFraud(honestAtt, honestSig, allOnes, 0, "", new bytes32[](0));

            // Fraudulent 1-gap claim on all-1s bitmask MUST slash with fraudType = 0x02
            IDESTA.EpochAttestation memory fraudAtt = _buildAtt(
                devHonest, 1, _genesisHead(devHonest), keccak256("R"), keccak256(allOnes), 1, 0x00, bytes32(0)
            );
            bytes memory fraudSig = _signP256(PK_R1, _attDigest(fraudAtt), false);
            desta.challengeBitmaskFraud(fraudAtt, fraudSig, allOnes, 0, "", new bytes32[](0));
            assertEq(desta.getDeviceState(devHonest).cfg & 0x08, 0x08, "SWAR fraud must slash");
        }
    }

    // =========================================================================
    // Group 6: Gap-Preserving Key Rotation, Post-Rotation Slashing & Revocation
    // =========================================================================

    function test_KeyRotation_PreservesGaps_DualAuth_And_PostRotationSlashing() public {
        bytes32 oldId = _registerR1(PK_R1, 8, false, bytes32("ROT-OLD"));
        bytes32 h0 = _genesisHead(oldId);

        // Anchor Epoch 1 with 15 gaps
        IDESTA.EpochAttestation memory ep1 = _buildAtt(
            oldId, 1, h0, keccak256("R1"), keccak256("B1"), 15, 0x00, bytes32(0)
        );
        bytes memory sigEp1 = _signP256(PK_R1, _attDigest(ep1), false);
        desta.anchorEpoch(ep1, h0, sigEp1, "");

        // Prepare dual-signed rotation from PK_R1 -> PK_R1_NEW
        (uint256 newQx, uint256 newQy) = vm.publicKeyP256(PK_R1_NEW);
        bytes memory newPkEnc = abi.encodePacked(newQx, newQy);
        bytes32 newSalt = bytes32("ROT-NEW");
        bytes32 expectedNewId = _expectedDeviceId(0x02, newPkEnc, newSalt);

        bytes32 rotDigest = keccak256(
            abi.encodePacked(
                bytes2(0x1901),
                desta.domainSeparator(),
                keccak256(abi.encode(desta.KEY_ROTATION_TYPEHASH(), oldId, expectedNewId, uint64(1)))
            )
        );
        bytes memory dualSig = abi.encode(
            _signP256(PK_R1, rotDigest, false),
            _signP256(PK_R1_NEW, rotDigest, false)
        );

        bytes32 newId = desta.rotateDeviceKey(oldId, 0x02, false, newPkEnc, newSalt, dualSig);
        assertEq(newId, expectedNewId);
        assertEq(desta.predecessorOf(newId), oldId);

        // Outgoing key is frozen (active=0, rotated=1)
        IDESTA.PackedState memory oldSt = desta.getDeviceState(oldId);
        assertEq(oldSt.cfg & 0x02, 0);
        assertEq(oldSt.cfg & 0x04, 0x04);

        // Successor inherits exact (head96, epoch=1, cumulativeGaps=15)
        IDESTA.PackedState memory newSt = desta.getDeviceState(newId);
        assertEq(newSt.head96, bytes12(ep1.stateHead));
        assertEq(newSt.epoch, 1);
        assertEq(newSt.cumulativeGaps, 15);

        // Successor seamlessly anchors Epoch 2 (+5 gaps -> 20 total)
        IDESTA.EpochAttestation memory ep2 = _buildAtt(
            newId, 2, ep1.stateHead, keccak256("R2"), keccak256("B2"), 5, 0x00, bytes32(0)
        );
        bytes memory sigEp2 = _signP256(PK_R1_NEW, _attDigest(ep2), false);
        desta.anchorEpoch(ep2, ep1.stateHead, sigEp2, "");
        assertEq(desta.getDeviceState(newId).cumulativeGaps, 20);

        // Post-rotation equivocation against retired oldId for epoch 1 slashes BOTH oldId and newId!
        IDESTA.EpochAttestation memory ep1Fork = _buildAtt(
            oldId, 1, h0, keccak256("R1-EVIL"), keccak256("B1"), 0, 0x00, bytes32(0)
        );
        bytes memory sigEp1Fork = _signP256(PK_R1, _attDigest(ep1Fork), false);

        desta.challengeEquivocation(ep1, sigEp1, ep1Fork, sigEp1Fork);

        assertEq(desta.getDeviceState(oldId).cfg & 0x08, 0x08, "Old key slashed");
        assertEq(desta.getDeviceState(newId).cfg & 0x08, 0x08, "Rotated successor slashed");
        assertEq(desta.getDeviceState(newId).cfg & 0x02, 0,    "Rotated successor deactivated");
    }

    function test_EmergencyRevocation_SelfSigned_Monotone() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("REV-TEST"));
        bytes32 revDigest = keccak256(
            abi.encodePacked(
                bytes2(0x1901),
                desta.domainSeparator(),
                keccak256(abi.encode(desta.DEVICE_REVOCATION_TYPEHASH(), devId, uint8(0x05), uint64(0)))
            )
        );
        bytes memory selfSig = _signP256(PK_R1, revDigest, false);

        desta.revokeDevice(devId, 0x05, selfSig);
        assertEq(desta.getDeviceState(devId).cfg & 0x02, 0);

        // Cannot re-revoke or re-activate
        vm.expectRevert(abi.encodeWithSelector(IDESTA.DeviceInactive.selector, devId));
        desta.revokeDevice(devId, 0x05, selfSig);
    }

    // =========================================================================
    // Group 7: DESTAEASResolver Bridge (Mode 0x01, Mode 0x02, Rotation & Revoke)
    // =========================================================================

    function test_EASResolver_SyncAnchor_SLACheckpoint_RotationAndRevoke() public {
        bytes32 devId = _registerR1(PK_R1, 10, false, bytes32("EAS-DEV")); // N = 1024
        bytes32 h0 = _genesisHead(devId);

        // Unauthorized caller reverts OnlyEAS
        DESTAEASResolver.Attestation memory emptyAtt;
        vm.expectRevert(DESTAEASResolver.OnlyEAS.selector);
        resolver.onAttest(emptyAtt, 0);

        // Mode 0x01: Synchronous pass-through anchor of Epoch 1 (5 gaps out of 1024 = 99.51% avail)
        IDESTA.EpochAttestation memory ep1 = _buildAtt(
            devId, 1, h0, keccak256("ER1"), keccak256("EB1"), 5, 0x00, bytes32(0)
        );
        bytes memory sig1 = _signP256(PK_R1, _attDigest(ep1), false);
        DESTAEASResolver.Attestation memory easSync = _makeEasAtt(
            abi.encodePacked(uint8(0x01), abi.encode(ep1, h0, sig1, bytes("")))
        );

        vm.prank(eas);
        assertTrue(resolver.onAttest(easSync, 0));
        assertEq(desta.getDeviceState(devId).epoch, 1);

        // Mode 0x02: Mint SLA Checkpoint Credential (99.51% >= 99.00% -> PASS)
        DESTAEASResolver.Attestation memory easCkpt1 = _makeEasAtt(abi.encodePacked(uint8(0x02), devId));
        vm.prank(eas);
        assertTrue(resolver.onAttest(easCkpt1, 0));

        // Duplicate checkpoint at same epoch rejected (non-advancing)
        vm.prank(eas);
        assertFalse(resolver.onAttest(easCkpt1, 0));

        // Unilateral revocation blocked while device is unslashed
        vm.prank(eas);
        assertFalse(resolver.onRevoke(easCkpt1, 0));

        // Rotate key after Epoch 1 (admin-authorized)
        (uint256 newQx, uint256 newQy) = vm.publicKeyP256(PK_R1_NEW);
        bytes memory newPkEnc = abi.encodePacked(newQx, newQy);
        vm.prank(admin);
        bytes32 newId = desta.rotateDeviceKey(devId, 0x02, false, newPkEnc, bytes32("EAS-DEV-2"), "");

        // Window (1, 2]: 14 gaps / 1024 = 98.63% (< 99.00% -> MUST REJECT).
        // Without checkpoint inheritance: (5+14) / 2048 = 99.07% (>= 99.00% -> would falsely PASS!).
        IDESTA.EpochAttestation memory ep2 = _buildAtt(
            newId, 2, ep1.stateHead, keccak256("ER2"), keccak256("EB2"), 14, 0x00, bytes32(0)
        );
        bytes memory sig2 = _signP256(PK_R1_NEW, _attDigest(ep2), false);
        desta.anchorEpoch(ep2, ep1.stateHead, sig2, "");

        DESTAEASResolver.Attestation memory easCkpt2 = _makeEasAtt(abi.encodePacked(uint8(0x02), newId));
        vm.prank(eas);
        assertFalse(resolver.onAttest(easCkpt2, 0), "Must enforce post-rotation window without re-scoring ep1");

        // Slash predecessor -> onRevoke now returns true for BOTH oldId and newId!
        IDESTA.EpochAttestation memory ep1Evil = _buildAtt(
            devId, 1, h0, keccak256("ER1-EVIL"), keccak256("EB1"), 0, 0x00, bytes32(0)
        );
        bytes memory sigEvil = _signP256(PK_R1, _attDigest(ep1Evil), false);
        desta.challengeEquivocation(ep1, sig1, ep1Evil, sigEvil);

        vm.prank(eas);
        assertTrue(resolver.onRevoke(easCkpt1, 0), "Old EAS attestation revocable post-slash");
        vm.prank(eas);
        assertTrue(resolver.onRevoke(easCkpt2, 0), "Rotated EAS attestation revocable post-slash");
    }

    // =========================================================================
    // Group 8: Depth-11 (N=2048) Merkle Benchmarks & Stateless Fuzz Tests
    // =========================================================================

    function test_VerifySampleAndGap_Depth11_N2048() public view {
        uint64 epoch = 42;
        uint16 slot = 1337;
        bytes16 salt = bytes16(keccak256("s-1337"));
        bytes32 sampleHash = keccak256("sample-1337");

        bytes32[] memory proof = new bytes32[](11);
        for (uint256 i = 0; i < 11; i++) {
            proof[i] = keccak256(abi.encode("sib", i));
        }

        bytes32 sampleRoot = _foldProof(_leafPresent(epoch, slot, salt, sampleHash), slot, proof);
        bytes32 gapRoot = _foldProof(_leafGap(epoch, slot, 0x01), slot, proof);

        assertTrue(desta.verifySampleInclusion(sampleRoot, epoch, slot, salt, sampleHash, proof));
        assertTrue(desta.verifyGapSentinel(gapRoot, epoch, slot, 0x01, proof));
        assertFalse(desta.verifyGapSentinel(sampleRoot, epoch, slot, 0x01, proof));
    }

    function testFuzz_StreamingMerkleEquivalenceAndProofs(
        uint8 log2Raw,
        uint16 slotRaw,
        bytes32 seed
    ) public view {
        uint8 d = uint8(bound(log2Raw, 1, 8)); // N in [2, 256] per fuzz run
        uint256 n = uint256(1) << d;
        uint16 target = uint16(slotRaw % n);

        bytes32[] memory leaves = new bytes32[](n);
        bytes16 targetSalt;
        bytes32 targetSampleHash;
        bool targetIsGap;

        for (uint256 j = 0; j < n; j++) {
            bytes32 h = keccak256(abi.encode(seed, j));
            bool isGap = (uint8(h[0]) & 0x03) == 0;
            if (isGap) {
                leaves[j] = _leafGap(7, uint16(j), 0x01);
            } else {
                bytes16 s = bytes16(h);
                bytes32 sh = keccak256(abi.encode("val", h));
                leaves[j] = _leafPresent(7, uint16(j), s, sh);
                if (j == target) {
                    targetSalt = s;
                    targetSampleHash = sh;
                }
            }
            if (j == target) targetIsGap = isGap;
        }

        bytes32 rootFull = _merkleRootFull(leaves);
        bytes32 rootStream = _merkleRootStreaming(leaves, d);
        assertEq(rootStream, rootFull);

        bytes32[] memory proof = _merkleProof(leaves, target);
        if (targetIsGap) {
            assertTrue(desta.verifyGapSentinel(rootStream, 7, target, 0x01, proof));
            assertFalse(desta.verifySampleInclusion(rootStream, 7, target, bytes16(0), bytes32(0), proof));
        } else {
            assertTrue(desta.verifySampleInclusion(rootStream, 7, target, targetSalt, targetSampleHash, proof));
            assertFalse(desta.verifyGapSentinel(rootStream, 7, target, 0x01, proof));
        }
    }

    function testFuzz_P256_LowSAccepted_HighSRejected(
        bytes32 merkleRoot,
        bytes32 bitmaskHash,
        uint32 gapRaw
    ) public {
        uint32 gapCount = uint32(bound(gapRaw, 0, 2048));
        bytes32 devId = _registerR1(PK_R1, 11, false, keccak256(abi.encode(merkleRoot, bitmaskHash, gapCount)));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, merkleRoot, bitmaskHash, gapCount, 0x00, bytes32(0)
        );
        bytes memory lowSig = _signP256(PK_R1, _attDigest(att), false);

        bytes32 r;
        uint256 s;
        assembly {
            r := mload(add(lowSig, 0x20))
            s := mload(add(lowSig, 0x40))
        }
        bytes memory highSig = abi.encodePacked(r, bytes32(R1_N - s));

        // High-s malleable twin MUST revert
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(att, h0, highSig, "");

        // Canonical low-s MUST succeed
        desta.anchorEpoch(att, h0, lowSig, "");
        assertEq(desta.getDeviceState(devId).cumulativeGaps, gapCount);
    }

    // =========================================================================
    // Test Helpers (Registration, Signing, Streaming Merkle, EAS Struct)
    // =========================================================================

    function _registerK1(uint8 log2Win, bytes32 salt) internal returns (bytes32) {
        return desta.registerDevice(0x01, log2Win, false, abi.encodePacked(vm.addr(PK_K1)), salt, admin);
    }

    function _registerR1(
        uint256 pk,
        uint8 log2Win,
        bool rehashSha256,
        bytes32 salt
    ) internal returns (bytes32) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(pk);
        return desta.registerDevice(0x02, log2Win, rehashSha256, abi.encodePacked(qx, qy), salt, admin);
    }

    function _registerERC1271(uint8 log2Win, bytes32 salt) internal returns (bytes32) {
        return desta.registerDevice(0x03, log2Win, false, abi.encodePacked(address(gateway)), salt, admin);
    }

    function _expectedDeviceId(
        uint8 alg,
        bytes memory pkEnc,
        bytes32 salt
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encodePacked("DESTA_DEV_V1", block.chainid, address(desta), alg, keccak256(pkEnc), salt)
        );
    }

    function _genesisHead(bytes32 devId) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("DESTA_V1", block.chainid, address(desta), devId));
    }

    function _buildAtt(
        bytes32 devId,
        uint64 epoch,
        bytes32 prevHead,
        bytes32 merkleRoot,
        bytes32 bitmaskHash,
        uint32 gapCount,
        uint8 daMode,
        bytes32 daCommitment
    ) internal pure returns (IDESTA.EpochAttestation memory att) {
        bytes32 head = keccak256(abi.encodePacked(prevHead, epoch, merkleRoot, bitmaskHash));
        att = IDESTA.EpochAttestation({
            deviceId: devId,
            epoch: epoch,
            stateHead: head,
            merkleRoot: merkleRoot,
            bitmaskHash: bitmaskHash,
            gapCount: gapCount,
            daMode: daMode,
            daCommitment: daCommitment
        });
    }

    function _attDigest(IDESTA.EpochAttestation memory att) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                desta.EPOCH_ATTESTATION_TYPEHASH(),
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
        return keccak256(abi.encodePacked(bytes2(0x1901), desta.domainSeparator(), structHash));
    }

    function _signK1(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        if (uint256(s) > K1_HALF_N) {
            s = bytes32(K1_N - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function _signP256(uint256 pk, bytes32 digest, bool rehashSha256) internal pure returns (bytes memory) {
        bytes32 m = rehashSha256 ? sha256(abi.encodePacked(digest)) : digest;
        (bytes32 r, bytes32 s) = vm.signP256(pk, m);
        if (uint256(s) > R1_HALF_N) {
            s = bytes32(R1_N - uint256(s));
        }
        return abi.encodePacked(r, s);
    }

    function _signERC1271(uint256 pkA, uint256 pkB, bytes32 digest) internal pure returns (bytes memory) {
        return abi.encodePacked(_signK1(pkA, digest), _signK1(pkB, digest));
    }

    function _leafPresent(
        uint64 epoch,
        uint16 slotIdx,
        bytes16 salt,
        bytes32 sampleHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x00), epoch, slotIdx, salt, sampleHash));
    }

    function _leafGap(uint64 epoch, uint16 slotIdx, uint8 reasonCode) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(0x02), epoch, slotIdx, reasonCode));
    }

    function _merkleRootFull(bytes32[] memory leaves) internal pure returns (bytes32) {
        uint256 len = leaves.length;
        bytes32[] memory cur = new bytes32[](len);
        for (uint256 i = 0; i < len; i++) cur[i] = leaves[i];
        while (len > 1) {
            uint256 nextLen = len >> 1;
            for (uint256 i = 0; i < nextLen; i++) {
                cur[i] = keccak256(abi.encodePacked(uint8(0x01), cur[2 * i], cur[2 * i + 1]));
            }
            len = nextLen;
        }
        return cur[0];
    }

    /// @dev Exact O(log N) MCU streaming Merkle frontier algorithm
    function _merkleRootStreaming(bytes32[] memory leaves, uint8 d) internal pure returns (bytes32 root) {
        bytes32[] memory frontier = new bytes32[](d);
        uint256 n = leaves.length;
        for (uint256 j = 0; j < n; j++) {
            bytes32 h = leaves[j];
            uint256 idx = j;
            uint8 lvl = 0;
            while ((idx & 1) == 1) {
                h = keccak256(abi.encodePacked(uint8(0x01), frontier[lvl], h));
                idx >>= 1;
                lvl++;
            }
            if (lvl < d) {
                frontier[lvl] = h;
            } else {
                root = h;
            }
        }
    }

    function _merkleProof(bytes32[] memory leaves, uint16 target) internal pure returns (bytes32[] memory) {
        uint256 len = leaves.length;
        uint256 depth = 0;
        for (uint256 t = len; t > 1; t >>= 1) depth++;

        bytes32[] memory proof = new bytes32[](depth);
        bytes32[] memory cur = new bytes32[](len);
        for (uint256 i = 0; i < len; i++) cur[i] = leaves[i];

        uint256 idx = target;
        for (uint256 lvl = 0; lvl < depth; lvl++) {
            proof[lvl] = cur[idx ^ 1];
            uint256 nextLen = len >> 1;
            for (uint256 i = 0; i < nextLen; i++) {
                cur[i] = keccak256(abi.encodePacked(uint8(0x01), cur[2 * i], cur[2 * i + 1]));
            }
            len = nextLen;
            idx >>= 1;
        }
        return proof;
    }

    function _foldProof(bytes32 leaf, uint16 slot, bytes32[] memory proof) internal pure returns (bytes32 h) {
        h = leaf;
        uint256 idx = slot;
        for (uint256 i = 0; i < proof.length; i++) {
            if ((idx & 1) == 0) {
                h = keccak256(abi.encodePacked(uint8(0x01), h, proof[i]));
            } else {
                h = keccak256(abi.encodePacked(uint8(0x01), proof[i], h));
            }
            idx >>= 1;
        }
    }

    function _makeEasAtt(bytes memory data) internal view returns (DESTAEASResolver.Attestation memory a) {
        a.uid = keccak256(data);
        a.schema = keccak256("DESTA-SCHEMA-V1");
        a.time = uint64(block.timestamp);
        a.revocable = true;
        a.data = data;
    }
}
