// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IDESTA, IDESTASlashHook} from "../src/interfaces/IDESTA.sol";
import {DESTA} from "../src/DESTA.sol";
import {DESTAEASResolver, Attestation} from "../src/adapters/DESTAEASResolver.sol";

/// @notice Minimal 2-of-3 ERC-1271 smart-contract gateway with strict ascending-signer check.
contract MockERC1271Gateway {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    mapping(address => bool) public isOwner;

    constructor(address o1, address o2, address o3) {
        isOwner[o1] = true;
        isOwner[o2] = true;
        isOwner[o3] = true;
    }

    function isValidSignature(bytes32 digest, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 130) return 0xffffffff;
        address prev = address(0);
        for (uint256 i; i < 2; ++i) {
            uint256 off = i * 65;
            bytes32 r = bytes32(sig[off : off + 32]);
            bytes32 s = bytes32(sig[off + 32 : off + 64]);
            uint8 v = uint8(sig[off + 64]);
            if (uint256(s) == 0 || uint256(s) > K1_HALF_N) return 0xffffffff;
            if (v != 27 && v != 28) return 0xffffffff;
            address rec = ecrecover(digest, v, r, s);
            if (rec == address(0) || !isOwner[rec] || rec <= prev) return 0xffffffff;
            prev = rec;
        }
        return MAGIC;
    }
}

/// @notice Bonded operator collateral vault implementing `IDESTASlashHook`.
contract MockStakingVault is IDESTASlashHook {
    address public immutable desta;
    mapping(bytes32 => uint256) public bondOf;
    uint256 public slashEvents;

    error OnlyDESTA();

    constructor(address _desta) {
        desta = _desta;
    }

    function postBond(bytes32 rootId) external payable {
        bondOf[rootId] += msg.value;
    }

    function onDeviceSlashed(
        bytes32 rootId,
        bytes32 /*deviceId*/,
        uint64 /*epoch*/,
        uint8 /*fraudType*/,
        address challenger
    ) external virtual override {
        if (msg.sender != desta) revert OnlyDESTA();
        ++slashEvents;
        uint256 payout = bondOf[rootId];
        if (payout > 0) {
            bondOf[rootId] = 0;
            (bool ok, ) = challenger.call{value: payout}("");
            require(ok, "bond payout failed");
        }
    }

    /// @notice Pull-based fallback if the 150k-gas push callback ever ran out of gas.
    function claimSlashedBond(bytes32 rootId) external {
        require(IDESTA(desta).isLineageSlashed(rootId), "not slashed");
        uint256 payout = bondOf[rootId];
        require(payout > 0, "no bond");
        address winner = IDESTA(desta).slashedBy(rootId);
        bondOf[rootId] = 0;
        (bool ok, ) = winner.call{value: payout}("");
        require(ok, "pull payout failed");
    }
}

/// @notice Malicious ERC-1271 gateway attempting return-bomb OOG griefing or dirty trailing bytes.
contract MockMaliciousERC1271Gateway {
    bool public dirtyWord;

    constructor(bool _dirtyWord) {
        dirtyWord = _dirtyWord;
    }

    function isValidSignature(bytes32, bytes calldata) external view returns (bytes4) {
        if (dirtyWord) {
            assembly {
                mstore(0x00, 0x1626ba7e00000000000000000000000000000000000000000000000000000001)
                return(0x00, 0x20)
            }
        }
        assembly {
            return(0x00, 0x28000)
        }
    }
}

/// @notice Staking vault whose push hook intentionally fails to test pull fallback + SlashHookFailed.
contract MockOOGStakingVault is MockStakingVault {
    constructor(address _desta) MockStakingVault(_desta) {}

    function onDeviceSlashed(
        bytes32,
        bytes32,
        uint64,
        uint8,
        address
    ) external pure override {
        assembly {
            invalid()
        }
    }
}

/// @title DESTATest — Conformance, Adversarial (A1–A4), Regression, and Fuzz Suite
contract DESTATest is Test {
    uint256 internal constant R1_P =
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    uint256 internal constant PK_R1 = 0x4445535441; // "DESTA"
    uint256 internal constant PK_K1 = 0xA11CE;

    uint256 internal gwPk1 = 0x101;
    uint256 internal gwPk2 = 0x102;
    uint256 internal gwPk3 = 0x103;

    DESTA internal desta;
    DESTAEASResolver internal resolver;
    MockERC1271Gateway internal gateway;
    MockStakingVault internal vault;
    uint256 internal origChainId;

    function setUp() public {
        vm.deal(address(this), 100 ether);
        origChainId = block.chainid;
        desta = new DESTA();
        resolver = new DESTAEASResolver(desta, address(this), 9500, 2, 1, 10, address(0));

        _sortGatewayKeys();
        gateway = new MockERC1271Gateway(vm.addr(gwPk1), vm.addr(gwPk2), vm.addr(gwPk3));
        vault = new MockStakingVault(address(desta));
    }

    function test_Registration_CurveValidationAndUniqueKeyGuard() public {
        bytes memory k1Enc = abi.encodePacked(vm.addr(PK_K1));
        bytes32 idK1 = desta.registerDevice(0x01, 11, false, k1Enc, bytes32("s1"), address(this));
        assertEq(desta.rootOf(idK1), idK1);
        assertTrue(desta.isKeyRegistered(0x01, k1Enc));

        bytes32 idR1 = _registerR1(PK_R1, 11, false, bytes32("s2"), address(this));
        assertEq(desta.rootOf(idR1), idR1);

        bytes memory gwEnc = abi.encodePacked(address(gateway));
        bytes32 idGw = desta.registerDevice(0x03, 11, false, gwEnc, bytes32("s3"), address(this));
        assertEq(desta.rootOf(idGw), idGw);

        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1);
        bytes memory r1Enc = abi.encodePacked(qx, qy);
        bytes32 expectedKeyHash = keccak256(abi.encodePacked(uint8(0x02), r1Enc));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.KeyAlreadyRegistered.selector, expectedKeyHash));
        desta.registerDevice(0x02, 11, false, r1Enc, bytes32("fresh-salt-launder"), address(this));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidWindowExponent.selector, uint8(17)));
        desta.registerDevice(0x01, 17, false, abi.encodePacked(vm.addr(0x999)), bytes32("w"), address(this));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x02)));
        desta.registerDevice(0x02, 4, false, abi.encodePacked(qx, qy + 1), bytes32("bad1"), address(this));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x02)));
        desta.registerDevice(0x02, 4, false, abi.encodePacked(uint256(0), uint256(0)), bytes32("bad2"), address(this));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x02)));
        desta.registerDevice(0x02, 4, false, abi.encodePacked(R1_P, qy), bytes32("bad3"), address(this));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSchemeOrKey.selector, uint8(0x03)));
        desta.registerDevice(0x03, 4, false, abi.encodePacked(vm.addr(0x777)), bytes32("bad4"), address(this));
    }

    function test_AnchorEpoch_Secp256k1_Mode01() public {
        bytes32 devId = desta.registerDevice(
            0x01, 11, false, abi.encodePacked(vm.addr(PK_K1)), bytes32("k1"), address(this)
        );
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att1 = _buildAtt(
            devId, 1, h0, keccak256("r1"), keccak256("b1"), 5, 1, 0x02, keccak256("cid1")
        );
        desta.anchorEpoch(att1, h0, _signK1(PK_K1, _attDigest(att1)), "");

        IDESTA.EpochAttestation memory att2 = _buildAtt(
            devId, 2, att1.stateHead, keccak256("r2"), keccak256("b2"), 3, 2, 0x02, keccak256("cid2")
        );
        desta.anchorEpoch(att2, att1.stateHead, _signK1(PK_K1, _attDigest(att2)), "");

        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        assertEq(s.epoch, 2);
        assertEq(s.cumulativeGaps, 8);
        assertEq(s.cumulativeExcursions, 3);
        assertEq(s.head96, bytes12(att2.stateHead));
    }

    function test_AnchorEpoch_Secp256r1_EIP7951_NativeAndSha256() public {
        bytes32 idRaw = _registerR1(PK_R1, 11, false, bytes32("r1-raw"), address(this));
        bytes32 h0Raw = _genesisHead(idRaw);
        IDESTA.EpochAttestation memory attRaw = _buildAtt(
            idRaw, 1, h0Raw, keccak256("mr"), keccak256("bm"), 12, 0, 0x02, keccak256("cid")
        );
        desta.anchorEpoch(attRaw, h0Raw, _signP256(PK_R1, _attDigest(attRaw), false), "");
        assertEq(desta.getDeviceState(idRaw).epoch, 1);

        uint256 pkSha = PK_R1 + 1;
        bytes32 idSha = _registerR1(pkSha, 11, true, bytes32("r1-sha"), address(this));
        bytes32 h0Sha = _genesisHead(idSha);
        IDESTA.EpochAttestation memory attSha = _buildAtt(
            idSha, 1, h0Sha, keccak256("mr2"), keccak256("bm2"), 4, 1, 0x02, keccak256("cid2")
        );
        bytes memory wrongSig = _signP256(pkSha, _attDigest(attSha), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, idSha, uint8(0x02)));
        desta.anchorEpoch(attSha, h0Sha, wrongSig, "");

        desta.anchorEpoch(attSha, h0Sha, _signP256(pkSha, _attDigest(attSha), true), "");
        assertEq(desta.getDeviceState(idSha).cumulativeExcursions, 1);
    }

    function test_AnchorEpoch_ERC1271_MultisigGateway() public {
        bytes32 devId = desta.registerDevice(
            0x03, 11, false, abi.encodePacked(address(gateway)), bytes32("gw"), address(this)
        );
        bytes32 h0 = _genesisHead(devId);
        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("mr"), keccak256("bm"), 0, 0, 0x00, bytes32(0)
        );
        bytes32 dig = _attDigest(att);

        bytes memory badOrder = bytes.concat(_signK1(gwPk2, dig), _signK1(gwPk1, dig));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x03)));
        desta.anchorEpoch(att, h0, badOrder, "");

        bytes memory goodQuorum = bytes.concat(_signK1(gwPk1, dig), _signK1(gwPk3, dig));
        desta.anchorEpoch(att, h0, goodQuorum, "");
        assertEq(desta.getDeviceState(devId).epoch, 1);
    }

    function test_AnchorEpochBatch_CatchUp16_PreservesGapsAndExcursions() public {
        bytes32 devId = _registerR1(PK_R1, 11, false, bytes32("batch16"), address(this));
        bytes32 h0 = _genesisHead(devId);

        uint256 m = 16;
        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](m);
        bytes[] memory sigs = new bytes[](m);
        bytes[] memory auxs = new bytes[](m);

        bytes32 prev = h0;
        uint48 expGaps;
        uint40 expExcur;
        for (uint256 i; i < m; ++i) {
            uint32 g = uint32(i * 3);
            uint32 x = uint32(i % 4);
            expGaps  += g;
            expExcur += x;
            atts[i] = _buildAtt(
                devId,
                uint64(i + 1),
                prev,
                keccak256(abi.encode("r", i)),
                keccak256(abi.encode("b", i)),
                g,
                x,
                0x02,
                keccak256(abi.encode("cid", i))
            );
            sigs[i] = _signP256(PK_R1, _attDigest(atts[i]), false);
            auxs[i] = "";
            prev = atts[i].stateHead;
        }

        desta.anchorEpochBatch(atts, h0, sigs, auxs);

        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        assertEq(s.epoch, 16);
        assertEq(s.cumulativeGaps, expGaps);
        assertEq(s.cumulativeExcursions, expExcur);
        assertEq(s.head96, bytes12(prev));
    }

    function test_AllFourDAModes_IncludingPreAndLateBoundBlobs() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("da-modes"), address(this));
        bytes32 prev = _genesisHead(devId);

        IDESTA.EpochAttestation memory a0 = _buildAtt(
            devId, 1, prev, keccak256("r0"), keccak256("b0"), 0, 0, 0x00, bytes32(0)
        );
        desta.anchorEpoch(a0, prev, _signP256(PK_R1, _attDigest(a0), false), "");
        prev = a0.stateHead;

        bytes memory payload = hex"c0ffee1234567890";
        IDESTA.EpochAttestation memory a1 = _buildAtt(
            devId, 2, prev, keccak256("r1"), keccak256("b1"), 1, 0, 0x01, keccak256(payload)
        );
        bytes memory s1 = _signP256(PK_R1, _attDigest(a1), false);
        vm.expectRevert(
            abi.encodeWithSelector(
                IDESTA.InvalidDACommitment.selector, uint8(0x01), keccak256(payload), keccak256(hex"dead")
            )
        );
        desta.anchorEpoch(a1, prev, s1, hex"dead");
        desta.anchorEpoch(a1, prev, s1, payload);
        prev = a1.stateHead;

        IDESTA.EpochAttestation memory a2 = _buildAtt(
            devId, 3, prev, keccak256("r2"), keccak256("b2"), 0, 1, 0x02, sha256("ipfs-cbor-frame")
        );
        desta.anchorEpoch(a2, prev, _signP256(PK_R1, _attDigest(a2), false), "");
        prev = a2.stateHead;

        bytes32 vB = bytes32(uint256(0x01) << 248 | uint256(uint248(uint256(sha256("kzg-comm")))));
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = vB;
        vm.blobhashes(blobs);

        IDESTA.EpochAttestation memory a3Late = _buildAtt(
            devId, 4, prev, keccak256("r3"), keccak256("b3"), 2, 0, 0x03, bytes32(0)
        );
        desta.anchorEpoch(
            a3Late, prev, _signP256(PK_R1, _attDigest(a3Late), false), abi.encodePacked(uint8(0), uint32(4096))
        );
        prev = a3Late.stateHead;

        IDESTA.EpochAttestation memory a4Pre = _buildAtt(
            devId, 5, prev, keccak256("r4"), keccak256("b4"), 0, 0, 0x03, vB
        );
        desta.anchorEpoch(a4Pre, prev, _signP256(PK_R1, _attDigest(a4Pre), false), hex"00");
        assertEq(desta.getDeviceState(devId).epoch, 5);
    }

    function test_A1_A2_Continuity_ExcursionBounds_Malleability_CrossChain() public {
        bytes32 devId = _registerR1(PK_R1, 4, false, bytes32("a1-a2"), address(this));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory skipAtt = _buildAtt(
            devId, 2, h0, keccak256("r"), keccak256("b"), 0, 0, 0x00, bytes32(0)
        );
        bytes memory skipSig = _signP256(PK_R1, _attDigest(skipAtt), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidEpochSequence.selector, uint64(1), uint64(2)));
        desta.anchorEpoch(skipAtt, h0, skipSig, "");

        IDESTA.EpochAttestation memory badGap = _buildAtt(
            devId, 1, h0, keccak256("r"), keccak256("b"), 17, 0, 0x00, bytes32(0)
        );
        bytes memory badGapSig = _signP256(PK_R1, _attDigest(badGap), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidGapCount.selector, uint32(17), uint32(16)));
        desta.anchorEpoch(badGap, h0, badGapSig, "");

        IDESTA.EpochAttestation memory badExcur = _buildAtt(
            devId, 1, h0, keccak256("r"), keccak256("b"), 10, 7, 0x00, bytes32(0)
        );
        bytes memory badExcurSig = _signP256(PK_R1, _attDigest(badExcur), false);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidExcursionCount.selector, uint32(7), uint32(6)));
        desta.anchorEpoch(badExcur, h0, badExcurSig, "");

        IDESTA.EpochAttestation memory valid1 = _buildAtt(
            devId, 1, h0, keccak256("r1"), keccak256("b1"), 2, 1, 0x00, bytes32(0)
        );
        bytes32 dig1 = _attDigest(valid1);
        bytes memory lowSSig = _signP256(PK_R1, dig1, false);
        uint256 rVal;
        uint256 sVal;
        assembly {
            rVal := mload(add(lowSSig, 0x20))
            sVal := mload(add(lowSSig, 0x40))
        }
        bytes memory highSSig = abi.encodePacked(bytes32(rVal), bytes32(R1_N - sVal));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(valid1, h0, highSSig, "");

        vm.chainId(999_999);
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(valid1, h0, lowSSig, "");
        vm.chainId(origChainId);

        desta.anchorEpoch(valid1, h0, lowSSig, "");
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidEpochSequence.selector, uint64(2), uint64(1)));
        desta.anchorEpoch(valid1, h0, lowSSig, "");
    }

    function test_A4_Equivocation_SameKey_BenignResignSafe_And_CollateralHook() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("bonded-dev"), address(vault));
        vault.postBond{value: 5 ether}(devId);
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory attA = _buildAtt(
            devId, 1, h0, keccak256("honest-root"), keccak256("bm"), 0, 0, 0x00, bytes32(0)
        );
        bytes memory sigA = _signP256(PK_R1, _attDigest(attA), false);

        vm.expectRevert(IDESTA.FraudProofInvalid.selector);
        desta.challengeEquivocation(attA, sigA, attA, sigA);

        IDESTA.EpochAttestation memory attB = _buildAtt(
            devId, 1, h0, keccak256("forked-root"), keccak256("bm"), 0, 0, 0x00, bytes32(0)
        );
        bytes memory sigB = _signP256(PK_R1, _attDigest(attB), false);

        address challenger = address(0xBEEF);
        uint256 balBefore = challenger.balance;
        vm.prank(challenger);
        desta.challengeEquivocation(attA, sigA, attB, sigB);

        assertEq(challenger.balance - balBefore, 5 ether);
        assertEq(vault.slashEvents(), 1);
        assertEq(desta.getDeviceState(devId).cfg & 0x0A, 0x08);

        vm.expectRevert(abi.encodeWithSelector(IDESTA.DeviceInactive.selector, devId));
        desta.challengeEquivocation(attA, sigA, attB, sigB);
    }

    function test_A4_CrossRotationEquivocation_SlashesEntireLineage() public {
        bytes32 id1 = _registerR1(PK_R1, 8, false, bytes32("rot-eq-1"), address(this));
        bytes32 h0 = _genesisHead(id1);

        IDESTA.EpochAttestation memory e1 = _buildAtt(
            id1, 1, h0, keccak256("r1"), keccak256("b1"), 0, 0, 0x00, bytes32(0)
        );
        desta.anchorEpoch(e1, h0, _signP256(PK_R1, _attDigest(e1), false), "");

        bytes32 id2 = _rotateR1ToR1(id1, PK_R1, PK_R1 + 10, bytes32("rot-eq-2"));

        IDESTA.EpochAttestation memory forkOld = _buildAtt(
            id1, 2, e1.stateHead, keccak256("r2-old"), keccak256("b2"), 0, 0, 0x00, bytes32(0)
        );
        IDESTA.EpochAttestation memory forkNew = _buildAtt(
            id2, 2, e1.stateHead, keccak256("r2-old"), keccak256("b2"), 0, 0, 0x00, bytes32(0)
        );
        desta.challengeEquivocation(
            forkOld,
            _signP256(PK_R1, _attDigest(forkOld), false),
            forkNew,
            _signP256(PK_R1 + 10, _attDigest(forkNew), false)
        );

        assertTrue((desta.getDeviceState(id1).cfg & 0x08) != 0);
        assertTrue((desta.getDeviceState(id2).cfg & 0x08) != 0);
        assertEq(desta.getDeviceState(id2).cfg & 0x02, 0);
    }

    function test_A4_BitmaskFraud_SWAR_AllOnes_Padding_AndWindowSizes() public {
        bytes32 idSmall = _registerR1(PK_R1, 2, false, bytes32("swar-d2"), address(this));
        bytes memory badPadMask = hex"b1";
        IDESTA.EpochAttestation memory attPad = _buildAtt(
            idSmall, 1, _genesisHead(idSmall), keccak256("r"), keccak256(badPadMask), 1, 0, 0x00, bytes32(0)
        );
        bytes32[] memory emptyProof = new bytes32[](0);
        desta.challengeBitmaskFraud(
            attPad, _signP256(PK_R1, _attDigest(attPad), false), badPadMask, 0, "", emptyProof
        );
        assertTrue((desta.getDeviceState(idSmall).cfg & 0x08) != 0);

        bytes32 idFull = _registerR1(PK_R1 + 1, 11, false, bytes32("swar-d11"), address(this));
        bytes memory allOnes = new bytes(256);
        for (uint256 i; i < 256; ++i) {
            allOnes[i] = 0xFF;
        }
        IDESTA.EpochAttestation memory honestFull = _buildAtt(
            idFull, 1, _genesisHead(idFull), keccak256("r"), keccak256(allOnes), 0, 0, 0x00, bytes32(0)
        );
        bytes memory honestSig = _signP256(PK_R1 + 1, _attDigest(honestFull), false);
        vm.expectRevert(IDESTA.FraudProofInvalid.selector);
        desta.challengeBitmaskFraud(honestFull, honestSig, allOnes, 0, "", emptyProof);

        IDESTA.EpochAttestation memory dishonestFull = _buildAtt(
            idFull, 1, _genesisHead(idFull), keccak256("r"), keccak256(allOnes), 5, 0, 0x00, bytes32(0)
        );
        desta.challengeBitmaskFraud(
            dishonestFull, _signP256(PK_R1 + 1, _attDigest(dishonestFull), false), allOnes, 0, "", emptyProof
        );
        assertTrue((desta.getDeviceState(idFull).cfg & 0x08) != 0);
    }

    function test_A4_BitmaskFraud_LeafTagContradiction_PresentAndGap() public {
        bytes32 idA = _registerR1(PK_R1 + 20, 2, false, bytes32("tag-a"), address(this));
        bytes16 salt1 = bytes16(keccak256("s1"));
        bytes32 sh1 = keccak256("hidden-excursion");
        bytes32[] memory leavesA = new bytes32[](4);
        leavesA[0] = _leafPresent(1, 0, bytes16(keccak256("s0")), keccak256("x0"));
        leavesA[1] = _leafPresent(1, 1, salt1, sh1);
        leavesA[2] = _leafPresent(1, 2, bytes16(keccak256("s2")), keccak256("x2"));
        leavesA[3] = _leafPresent(1, 3, bytes16(keccak256("s3")), keccak256("x3"));

        bytes memory maskA = hex"b0";
        IDESTA.EpochAttestation memory attA = _buildAtt(
            idA, 1, _genesisHead(idA), _merkleRootFull(leavesA), keccak256(maskA), 1, 0, 0x00, bytes32(0)
        );
        bytes32[] memory proof1 = _merkleProof(leavesA, 1);
        desta.challengeBitmaskFraud(
            attA,
            _signP256(PK_R1 + 20, _attDigest(attA), false),
            maskA,
            1,
            abi.encodePacked(salt1, sh1),
            proof1
        );
        assertTrue((desta.getDeviceState(idA).cfg & 0x08) != 0);

        bytes32 idB = _registerR1(PK_R1 + 21, 2, false, bytes32("tag-b"), address(this));
        bytes32[] memory leavesB = new bytes32[](4);
        leavesB[0] = _leafPresent(1, 0, bytes16(keccak256("s0")), keccak256("x0"));
        leavesB[1] = _leafPresent(1, 1, bytes16(keccak256("s1")), keccak256("x1"));
        leavesB[2] = _leafGap(1, 2, 0x02);
        leavesB[3] = _leafPresent(1, 3, bytes16(keccak256("s3")), keccak256("x3"));

        bytes memory maskB = hex"f0";
        IDESTA.EpochAttestation memory attB = _buildAtt(
            idB, 1, _genesisHead(idB), _merkleRootFull(leavesB), keccak256(maskB), 0, 0, 0x00, bytes32(0)
        );
        bytes32[] memory proof2 = _merkleProof(leavesB, 2);
        desta.challengeBitmaskFraud(
            attB,
            _signP256(PK_R1 + 21, _attDigest(attB), false),
            maskB,
            2,
            hex"02",
            proof2
        );
        assertTrue((desta.getDeviceState(idB).cfg & 0x08) != 0);
    }

    function test_KeyRotation_DualSigMandatory_RejectsUnilateralAdmin() public {
        bytes32 oldId = _registerR1(PK_R1, 11, false, bytes32("rot-1"), address(this));
        bytes32 h0 = _genesisHead(oldId);

        IDESTA.EpochAttestation memory att1 = _buildAtt(
            oldId, 1, h0, keccak256("r1"), keccak256("b1"), 42, 3, 0x00, bytes32(0)
        );
        desta.anchorEpoch(att1, h0, _signP256(PK_R1, _attDigest(att1), false), "");

        (uint256 qxNew, uint256 qyNew) = vm.publicKeyP256(PK_R1 + 50);
        bytes memory newPkEnc = abi.encodePacked(qxNew, qyNew);
        vm.expectRevert(IDESTA.Unauthorized.selector);
        desta.rotateDeviceKey(oldId, 0x02, false, newPkEnc, bytes32("rot-2"), "");

        bytes32 newId = _rotateR1ToR1(oldId, PK_R1, PK_R1 + 50, bytes32("rot-2"));
        assertEq(desta.rootOf(newId), oldId);
        assertEq(desta.predecessorOf(newId), oldId);
        assertEq(desta.successorOf(oldId), newId);

        IDESTA.PackedState memory sNew = desta.getDeviceState(newId);
        assertEq(sNew.epoch, 1);
        assertEq(sNew.cumulativeGaps, 42);
        assertEq(sNew.cumulativeExcursions, 3);
        assertEq(sNew.head96, bytes12(att1.stateHead));

        IDESTA.EpochAttestation memory att2 = _buildAtt(
            newId, 2, att1.stateHead, keccak256("r2"), keccak256("b2"), 8, 1, 0x00, bytes32(0)
        );
        desta.anchorEpoch(att2, att1.stateHead, _signP256(PK_R1 + 50, _attDigest(att2), false), "");
        assertEq(desta.getDeviceState(newId).cumulativeGaps, 50);
        assertEq(desta.getDeviceState(newId).cumulativeExcursions, 4);
    }

    function test_RevokeDevice_AdminAndSelfSig_MonotoneTerminal() public {
        bytes32 idAdmin = _registerR1(PK_R1 + 60, 8, false, bytes32("rev-adm"), address(this));
        vm.prank(address(0xDEAD));
        vm.expectRevert(IDESTA.Unauthorized.selector);
        desta.revokeDevice(idAdmin, 0x01, "");

        desta.revokeDevice(idAdmin, 0x01, "");
        assertEq(desta.getDeviceState(idAdmin).cfg & 0x02, 0);

        uint256 pkSelf = PK_R1 + 61;
        bytes32 idSelf = _registerR1(pkSelf, 8, false, bytes32("rev-self"), address(0x1234));
        bytes32 revDigest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                desta.domainSeparator(),
                keccak256(abi.encode(desta.DEVICE_REVOCATION_TYPEHASH(), idSelf, uint8(0x02), uint64(0)))
            )
        );
        desta.revokeDevice(idSelf, 0x02, _signP256(pkSelf, revDigest, false));
        assertEq(desta.getDeviceState(idSelf).cfg & 0x02, 0);
    }

    function test_EASResolver_Mode01_SynchronousPassThrough() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("eas-m1"), address(this));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, keccak256("r1"), keccak256("b1"), 2, 1, 0x02, keccak256("cid")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);
        bytes memory easData = abi.encodePacked(uint8(0x01), abi.encode(att, h0, sig, bytes("")));

        assertTrue(resolver.attest(_easAtt(easData)));
        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        assertEq(s.epoch, 1);
        assertEq(s.cumulativeGaps, 2);
        assertEq(s.cumulativeExcursions, 1);
    }

    function test_EASResolver_20Rotations_NoDoubleCredit_And_FailedWindowSettlement() public {
        uint256 curPk = 0x5000;
        bytes32 rootId = _registerR1(curPk, 8, false, bytes32("eas-root"), address(this));
        bytes32 prev = _genesisHead(rootId);

        IDESTA.EpochAttestation memory e1 = _buildAtt(
            rootId, 1, prev, keccak256("er1"), keccak256("eb1"), 1, 1, 0x00, bytes32(0)
        );
        desta.anchorEpoch(e1, prev, _signP256(curPk, _attDigest(e1), false), "");
        IDESTA.EpochAttestation memory e2 = _buildAtt(
            rootId, 2, e1.stateHead, keccak256("er2"), keccak256("eb2"), 1, 0, 0x00, bytes32(0)
        );
        desta.anchorEpoch(e2, e1.stateHead, _signP256(curPk, _attDigest(e2), false), "");
        prev = e2.stateHead;

        vm.expectRevert(
            abi.encodeWithSelector(DESTAEASResolver.WindowCompliant.selector, rootId, uint40(0), uint40(2))
        );
        resolver.settleFailedWindow(rootId);

        assertTrue(resolver.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(rootId))), 0));
        (uint40 cpEp, , , ) = resolver.lastCkpt(rootId);
        assertEq(cpEp, 2);

        IDESTA.EpochAttestation memory e3 = _buildAtt(
            rootId, 3, prev, keccak256("er3"), keccak256("eb3"), 0, 0, 0x00, bytes32(0)
        );
        desta.anchorEpoch(e3, prev, _signP256(curPk, _attDigest(e3), false), "");
        prev = e3.stateHead;

        bytes32 curId = rootId;
        for (uint256 hop = 1; hop <= 20; ++hop) {
            uint256 nextPk = curPk + 1;
            curId = _rotateR1ToR1(curId, curPk, nextPk, bytes32(hop));
            curPk = nextPk;
        }
        assertEq(desta.rootOf(curId), rootId);

        assertFalse(resolver.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(rootId))), 0));

        assertTrue(resolver.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(curId))), 0));
        (cpEp, , , ) = resolver.lastCkpt(rootId);
        assertEq(cpEp, 3);

        IDESTA.EpochAttestation memory e4Bad = _buildAtt(
            curId, 4, prev, keccak256("er4"), keccak256("eb4"), 0, 5, 0x00, bytes32(0)
        );
        desta.anchorEpoch(e4Bad, prev, _signP256(curPk, _attDigest(e4Bad), false), "");
        assertFalse(resolver.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(curId))), 0));

        (uint40 fromEp, uint40 toEp) = resolver.settleFailedWindow(curId);
        assertEq(fromEp, 3);
        assertEq(toEp, 4);
        (, , , uint32 fails) = resolver.lastCkpt(rootId);
        assertEq(fails, 1);

        Attestation memory revQuery = _easAtt(abi.encodePacked(uint8(0x02), abi.encode(curId)));
        assertFalse(resolver.onRevoke(revQuery, 0));

        IDESTA.EpochAttestation memory e4Fork = _buildAtt(
            curId, 4, prev, keccak256("er4-fork"), keccak256("eb4"), 0, 0, 0x00, bytes32(0)
        );
        desta.challengeEquivocation(
            e4Bad,
            _signP256(curPk, _attDigest(e4Bad), false),
            e4Fork,
            _signP256(curPk, _attDigest(e4Fork), false)
        );
        assertTrue(resolver.onRevoke(revQuery, 0));
    }

    function test_MerkleInclusionAndGapSentinel_Depth11_N2048() public view {
        uint256 n = 2048;
        bytes32[] memory leaves = new bytes32[](n);
        bytes16 targetSalt = bytes16(keccak256("slot-1337-salt"));
        bytes32 targetSample = keccak256("vibration_rms=0.42g");

        for (uint256 j; j < n; ++j) {
            if (j == 1337) {
                leaves[j] = _leafPresent(9, uint16(j), targetSalt, targetSample);
            } else if (j == 2001) {
                leaves[j] = _leafGap(9, uint16(j), 0x02);
            } else {
                leaves[j] = _leafPresent(9, uint16(j), bytes16(uint128(j + 1)), bytes32(j));
            }
        }
        bytes32 root = _merkleRootFull(leaves);
        assertEq(_merkleRootStreaming(leaves, 11), root);

        bytes32[] memory p1337 = _merkleProof(leaves, 1337);
        assertTrue(desta.verifySampleInclusion(root, 9, 1337, targetSalt, targetSample, p1337));
        assertFalse(desta.verifySampleInclusion(root, 9, 1338, targetSalt, targetSample, p1337));
        assertFalse(desta.verifyGapSentinel(root, 9, 1337, 0x02, p1337));

        bytes32[] memory p2001 = _merkleProof(leaves, 2001);
        assertTrue(desta.verifyGapSentinel(root, 9, 2001, 0x02, p2001));
        assertFalse(desta.verifyGapSentinel(root, 9, 2001, 0x01, p2001));
    }

    function test_WorkedCase_ColdChainExcursionCulling_N4() public {
        // Canonical N = 4 (log2Window = 2) Cold-Chain Excursion Vector:
        //   slot j=0: 4.10 C (nominal, present, B_1[0]=1)
        //   slot j=1: GAP    (RF fade, reason=0x01, B_1[1]=0 => gapCount=1)
        //   slot j=2: 7.80 C (SLA EXCURSION > 5.0 C, present, B_1[2]=1 => excursionCount=1)
        //   slot j=3: 4.20 C (nominal, present, B_1[3]=1)
        // Packed MSB-first bitmask: 1011_0000_2 = 0xB0
        bytes32 devId = _registerR1(PK_R1, 2, false, bytes32("COLDCHAIN-UNIT-01"), address(this));
        bytes32 h0 = _genesisHead(devId);

        bytes16 salt0 = bytes16(keccak256("salt-0"));
        bytes16 salt2 = bytes16(keccak256("salt-2"));
        bytes16 salt3 = bytes16(keccak256("salt-3"));

        bytes32 sampleHash0 = keccak256("temp_c=4.10;ts=1735689600");
        bytes32 sampleHash2 = keccak256("temp_c=7.80;ts=1735689602");
        bytes32 sampleHash3 = keccak256("temp_c=4.20;ts=1735689603");

        bytes32[] memory leaves = new bytes32[](4);
        leaves[0] = _leafPresent(1, 0, salt0, sampleHash0);
        leaves[1] = _leafGap(1, 1, 0x01);
        leaves[2] = _leafPresent(1, 2, salt2, sampleHash2);
        leaves[3] = _leafPresent(1, 3, salt3, sampleHash3);

        bytes32 rootFull = _merkleRootFull(leaves);
        bytes32 rootStream = _merkleRootStreaming(leaves, 2);
        assertEq(rootStream, rootFull);

        assertTrue(desta.verifySampleInclusion(rootFull, 1, 0, salt0, sampleHash0, _merkleProof(leaves, 0)));
        assertTrue(desta.verifyGapSentinel(rootFull, 1, 1, 0x01, _merkleProof(leaves, 1)));
        assertTrue(desta.verifySampleInclusion(rootFull, 1, 2, salt2, sampleHash2, _merkleProof(leaves, 2)));
        assertTrue(desta.verifySampleInclusion(rootFull, 1, 3, salt3, sampleHash3, _merkleProof(leaves, 3)));

        bytes memory bitmask = hex"b0";
        bytes32 bitmaskHash = keccak256(bitmask);
        assertEq(bitmaskHash, 0x7309e659d3b54b90dd276da6f341ea74b95ec755e381715e7140b0cef2f8d99f);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, rootStream, bitmaskHash, 1, 1, 0x02, keccak256("cid-ep1")
        );
        bytes32 digest = _attDigest(att);
        bytes memory sig = _signP256(PK_R1, digest, false);

        console2.log("WORKED_VECTOR_DEVID:");
        console2.logBytes32(devId);
        console2.log("WORKED_VECTOR_R1:");
        console2.logBytes32(rootStream);
        console2.log("WORKED_VECTOR_BMHASH:");
        console2.logBytes32(bitmaskHash);
        console2.log("WORKED_VECTOR_H1:");
        console2.logBytes32(att.stateHead);
        console2.log("WORKED_VECTOR_ZETA1:");
        console2.logBytes32(digest);

        IDESTA.EpochAttestation memory hideExcur = _buildAtt(
            devId, 1, h0, rootStream, bitmaskHash, 1, 0, 0x02, keccak256("cid-ep1")
        );
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(hideExcur, h0, sig, "");

        IDESTA.EpochAttestation memory hideAsGap = _buildAtt(
            devId, 1, h0, rootStream, bitmaskHash, 2, 0, 0x02, keccak256("cid-ep1")
        );
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(hideAsGap, h0, sig, "");

        desta.anchorEpoch(att, h0, sig, "");
        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        assertEq(s.epoch, 1);
        assertEq(s.cumulativeGaps, 1);
        assertEq(s.cumulativeExcursions, 1);
    }

    function testFuzz_P256LowSAndHighSRejection(uint256 rawKeySeed, bytes32 msgSeed) public {
        uint256 pk = (rawKeySeed % (R1_N - 2)) + 1;
        bytes32 devId = _registerR1(pk, 4, false, msgSeed, address(this));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory att = _buildAtt(
            devId, 1, h0, msgSeed, keccak256(abi.encodePacked(msgSeed)), 1, 1, 0x00, bytes32(0)
        );
        bytes32 dig = _attDigest(att);
        bytes memory lowSig = _signP256(pk, dig, false);

        uint256 rVal;
        uint256 sVal;
        assembly {
            rVal := mload(add(lowSig, 0x20))
            sVal := mload(add(lowSig, 0x40))
        }
        bytes memory highSig = abi.encodePacked(bytes32(rVal), bytes32(R1_N - sVal));

        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, devId, uint8(0x02)));
        desta.anchorEpoch(att, h0, highSig, "");

        desta.anchorEpoch(att, h0, lowSig, "");
        assertEq(desta.getDeviceState(devId).epoch, 1);
    }

    function testFuzz_StreamingMerkleEquivalenceAndProofs(
        uint8 rawD,
        uint256 maskSeed,
        uint16 rawSlot
    ) public view {
        uint8 d = rawD % 9;
        uint256 n = uint256(1) << d;
        uint16 slot = uint16(rawSlot % n);

        bytes32[] memory leaves = new bytes32[](n);
        bool slotIsPresent;
        bytes16 slotSalt = bytes16(uint128(maskSeed));
        bytes32 slotSample = keccak256(abi.encodePacked(maskSeed, slot));

        for (uint256 j; j < n; ++j) {
            bool present = ((uint256(keccak256(abi.encode(maskSeed, j))) & 1) == 1);
            if (j == slot) slotIsPresent = present;
            if (present) {
                bytes16 sj = j == slot ? slotSalt : bytes16(uint128(j + 1));
                bytes32 xj = j == slot ? slotSample : bytes32(j + 100);
                leaves[j] = _leafPresent(7, uint16(j), sj, xj);
            } else {
                leaves[j] = _leafGap(7, uint16(j), 0x01);
            }
        }

        bytes32 rootFull = _merkleRootFull(leaves);
        bytes32 rootStream = _merkleRootStreaming(leaves, d);
        assertEq(rootStream, rootFull);

        bytes32[] memory proof = _merkleProof(leaves, slot);
        if (slotIsPresent) {
            assertTrue(desta.verifySampleInclusion(rootFull, 7, slot, slotSalt, slotSample, proof));
            assertFalse(desta.verifyGapSentinel(rootFull, 7, slot, 0x01, proof));
        } else {
            assertTrue(desta.verifyGapSentinel(rootFull, 7, slot, 0x01, proof));
            assertFalse(desta.verifySampleInclusion(rootFull, 7, slot, slotSalt, slotSample, proof));
        }
    }

    function test_LateBoundBlob_RelayerAuth_And_FrontRunBlocked() public {
        bytes32 devId = _registerR1(PK_R1, 8, false, bytes32("lb-blob"), address(this));
        bytes32 h0 = _genesisHead(devId);

        bytes32 vB = bytes32(uint256(0x01) << 248 | uint256(uint248(uint256(sha256("blob-auth")))));
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = vB;
        vm.blobhashes(blobs);

        IDESTA.EpochAttestation memory aLate = _buildAtt(
            devId, 1, h0, keccak256("r1"), keccak256("b1"), 0, 0, 0x03, bytes32(0)
        );
        bytes memory sig1 = _signP256(PK_R1, _attDigest(aLate), false);

        vm.prank(address(0xBAD));
        vm.expectRevert(IDESTA.Unauthorized.selector);
        desta.anchorEpoch(aLate, h0, sig1, abi.encodePacked(uint8(0), uint32(1024)));

        address relayer = address(0xCAFE);
        desta.setRelayer(devId, relayer);
        assertEq(desta.relayerOf(devId), relayer);

        vm.prank(relayer);
        vm.expectEmit(true, true, true, true, address(desta));
        emit IDESTA.BlobAttached(devId, 1, vB, 1024);
        desta.anchorEpoch(aLate, h0, sig1, abi.encodePacked(uint8(0), uint32(1024)));

        IDESTA.EpochAttestation memory aPre = _buildAtt(
            devId, 2, aLate.stateHead, keccak256("r2"), keccak256("b2"), 0, 0, 0x03, vB
        );
        bytes memory sig2 = _signP256(PK_R1, _attDigest(aPre), false);
        vm.prank(address(0xBAD));
        desta.anchorEpoch(aPre, aLate.stateHead, sig2, hex"00");
        assertEq(desta.getDeviceState(devId).epoch, 2);
    }

    function test_ERC1271_ReturnBomb_And_DirtyWord_Rejected() public {
        MockMaliciousERC1271Gateway bombGw = new MockMaliciousERC1271Gateway(false);
        MockMaliciousERC1271Gateway dirtyGw = new MockMaliciousERC1271Gateway(true);

        bytes32 idBomb = desta.registerDevice(0x03, 8, false, abi.encodePacked(address(bombGw)), bytes32("bomb"), address(this));
        bytes32 h0Bomb = _genesisHead(idBomb);
        IDESTA.EpochAttestation memory attBomb = _buildAtt(idBomb, 1, h0Bomb, keccak256("r"), keccak256("b"), 0, 0, 0x00, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, idBomb, uint8(0x03)));
        desta.anchorEpoch(attBomb, h0Bomb, hex"01", "");

        bytes32 idDirty = desta.registerDevice(0x03, 8, false, abi.encodePacked(address(dirtyGw)), bytes32("dirty"), address(this));
        bytes32 h0Dirty = _genesisHead(idDirty);
        IDESTA.EpochAttestation memory attDirty = _buildAtt(idDirty, 1, h0Dirty, keccak256("r"), keccak256("b"), 0, 0, 0x00, bytes32(0));
        vm.expectRevert(abi.encodeWithSelector(IDESTA.InvalidSignature.selector, idDirty, uint8(0x03)));
        desta.anchorEpoch(attDirty, h0Dirty, hex"01", "");
    }

    function test_O1LineageSlash_Depth64_And_PullFallbackWhenHookOOG() public {
        MockOOGStakingVault oogVault = new MockOOGStakingVault(address(desta));
        uint256 curPk = 0x8000;
        bytes32 rootId = _registerR1(curPk, 8, false, bytes32("d64-root"), address(oogVault));
        oogVault.postBond{value: 3 ether}(rootId);

        bytes32 curId = rootId;
        bytes32 midId;
        for (uint256 hop = 1; hop <= 64; ++hop) {
            uint256 nextPk = curPk + 1;
            curId = _rotateR1ToR1(curId, curPk, nextPk, bytes32(hop));
            if (hop == 32) midId = curId;
            curPk = nextPk;
        }

        bytes32 h0 = _genesisHead(rootId);
        IDESTA.EpochAttestation memory attA = _buildAtt(rootId, 1, h0, keccak256("a"), keccak256("b"), 0, 0, 0x00, bytes32(0));
        IDESTA.EpochAttestation memory attB = _buildAtt(curId,  1, h0, keccak256("a"), keccak256("b"), 0, 0, 0x00, bytes32(0));

        bytes memory sigA = _signP256(0x8000, _attDigest(attA), false);
        bytes memory sigB = _signP256(curPk,  _attDigest(attB), false);

        address challenger = address(0xC0DE);
        uint256 balBefore = challenger.balance;
        vm.prank(challenger);
        vm.expectEmit(true, true, false, false, address(desta));
        emit IDESTA.SlashHookFailed(rootId, address(oogVault));
        desta.challengeEquivocation(attA, sigA, attB, sigB);

        assertTrue(desta.isLineageSlashed(rootId));
        assertTrue(desta.isLineageSlashed(midId));
        assertTrue(desta.isLineageSlashed(curId));
        assertTrue((desta.getDeviceState(midId).cfg & 0x08) != 0);
        assertEq(desta.getDeviceState(curId).cfg & 0x02, 0);
        assertEq(desta.slashedBy(curId), challenger);

        oogVault.claimSlashedBond(rootId);
        assertEq(challenger.balance - balBefore, 3 ether);
    }

    function test_EASResolver_MinWindow_RevokedTip_BatchCatchup_And_AttesterAuth() public {
        DESTAEASResolver strict = new DESTAEASResolver(desta, address(this), 9500, 1, 4, 8, address(0));
        bytes32 devId = _registerR1(0x9001, 8, false, bytes32("strict-eas"), address(this));
        bytes32 prev = _genesisHead(devId);

        IDESTA.EpochAttestation memory e1 = _buildAtt(devId, 1, prev, keccak256("r1"), keccak256("b1"), 26, 1, 0x00, bytes32(0));
        desta.anchorEpoch(e1, prev, _signP256(0x9001, _attDigest(e1), false), "");
        prev = e1.stateHead;

        assertFalse(strict.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(devId))), 0));

        vm.expectRevert(abi.encodeWithSelector(DESTAEASResolver.WindowCompliant.selector, devId, uint40(0), uint40(1)));
        strict.settleFailedWindow(devId);

        for (uint64 ep = 2; ep <= 4; ++ep) {
            IDESTA.EpochAttestation memory e = _buildAtt(devId, ep, prev, keccak256(abi.encode("r", ep)), keccak256(abi.encode("b", ep)), 0, 0, 0x00, bytes32(0));
            desta.anchorEpoch(e, prev, _signP256(0x9001, _attDigest(e), false), "");
            prev = e.stateHead;
        }

        Attestation memory hijack = _easAtt(abi.encodePacked(uint8(0x02), abi.encode(devId)));
        hijack.attester = address(0xBAD);
        assertFalse(strict.onAttest(hijack, 0));

        assertTrue(strict.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(devId))), 0));

        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](10);
        bytes[] memory sigs = new bytes[](10);
        bytes[] memory auxs = new bytes[](10);
        bytes32 batchInit = prev;
        for (uint256 i; i < 10; ++i) {
            atts[i] = _buildAtt(devId, uint64(5 + i), prev, keccak256(abi.encode("br", i)), keccak256(abi.encode("bb", i)), 0, 0, 0x00, bytes32(0));
            sigs[i] = _signP256(0x9001, _attDigest(atts[i]), false);
            auxs[i] = "";
            prev = atts[i].stateHead;
        }
        desta.anchorEpochBatch(atts, batchInit, sigs, auxs);
        vm.expectRevert(abi.encodeWithSelector(DESTAEASResolver.WindowCompliant.selector, devId, uint40(4), uint40(14)));
        strict.settleFailedWindow(devId);
        assertTrue(strict.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(devId))), 0));

        IDESTA.EpochAttestation memory e15 = _buildAtt(devId, 15, prev, keccak256("r15"), keccak256("b15"), 0, 0, 0x00, bytes32(0));
        desta.anchorEpoch(e15, prev, _signP256(0x9001, _attDigest(e15), false), "");
        desta.revokeDevice(devId, 0x01, "");
        assertTrue(strict.onAttest(_easAtt(abi.encodePacked(uint8(0x02), abi.encode(devId))), 0));
    }

    function testFuzz_PackedStateBitfieldsRoundtrip(
        uint16 g1Raw,
        uint16 x1Raw,
        uint16 g2Raw,
        uint16 x2Raw
    ) public {
        uint32 g1 = uint32(g1Raw) % 2049;
        uint32 x1 = uint32(x1Raw) % (2048 - g1 + 1);
        uint32 g2 = uint32(g2Raw) % 2049;
        uint32 x2 = uint32(x2Raw) % (2048 - g2 + 1);

        bytes32 devId = _registerR1(PK_R1, 11, false, keccak256(abi.encode(g1, x1, g2, x2)), address(this));
        bytes32 h0 = _genesisHead(devId);

        IDESTA.EpochAttestation memory a1 = _buildAtt(
            devId, 1, h0, keccak256("r1"), keccak256("b1"), g1, x1, 0x00, bytes32(0)
        );
        desta.anchorEpoch(a1, h0, _signP256(PK_R1, _attDigest(a1), false), "");

        IDESTA.EpochAttestation memory a2 = _buildAtt(
            devId, 2, a1.stateHead, keccak256("r2"), keccak256("b2"), g2, x2, 0x00, bytes32(0)
        );
        desta.anchorEpoch(a2, a1.stateHead, _signP256(PK_R1, _attDigest(a2), false), "");

        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        assertEq(s.head96, bytes12(a2.stateHead));
        assertEq(s.epoch, 2);
        assertEq(s.cumulativeGaps, uint48(g1) + uint48(g2));
        assertEq(s.cumulativeExcursions, uint40(x1) + uint40(x2));
    }

    function _registerR1(
        uint256 privKey,
        uint8 log2Window,
        bool rehashSha256,
        bytes32 salt,
        address admin
    ) internal returns (bytes32) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(privKey);
        return desta.registerDevice(0x02, log2Window, rehashSha256, abi.encodePacked(qx, qy), salt, admin);
    }

    function _rotateR1ToR1(
        bytes32 oldId,
        uint256 oldPk,
        uint256 newPk,
        bytes32 newSalt
    ) internal returns (bytes32) {
        (uint256 qxNew, uint256 qyNew) = vm.publicKeyP256(newPk);
        bytes memory newPkEnc = abi.encodePacked(qxNew, qyNew);
        bytes32 expectedNewId = keccak256(
            abi.encodePacked(
                "DESTA_DEV_V1",
                block.chainid,
                address(desta),
                uint8(0x02),
                keccak256(newPkEnc),
                newSalt
            )
        );
        uint64 rotEpoch = desta.getDeviceState(oldId).epoch;
        bytes32 rotDigest = keccak256(
            abi.encodePacked(
                "\x19\x01",
                desta.domainSeparator(),
                keccak256(abi.encode(desta.KEY_ROTATION_TYPEHASH(), oldId, expectedNewId, rotEpoch))
            )
        );
        bytes memory dualSig = abi.encode(
            _signP256(oldPk, rotDigest, false),
            _signP256(newPk, rotDigest, false)
        );
        return desta.rotateDeviceKey(oldId, 0x02, false, newPkEnc, newSalt, dualSig);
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
        uint32 excursionCount,
        uint8 daMode,
        bytes32 daCommitment
    ) internal pure returns (IDESTA.EpochAttestation memory att) {
        bytes32 h = keccak256(
            abi.encodePacked(prevHead, epoch, merkleRoot, bitmaskHash, excursionCount)
        );
        att = IDESTA.EpochAttestation({
            deviceId:       devId,
            epoch:          epoch,
            stateHead:      h,
            merkleRoot:     merkleRoot,
            bitmaskHash:    bitmaskHash,
            gapCount:       gapCount,
            excursionCount: excursionCount,
            daMode:         daMode,
            daCommitment:   daCommitment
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
                att.excursionCount,
                att.daMode,
                att.daCommitment
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", desta.domainSeparator(), structHash));
    }

    function _signP256(uint256 privKey, bytes32 digest, bool rehashSha256) internal pure returns (bytes memory) {
        bytes32 m = rehashSha256 ? sha256(abi.encodePacked(digest)) : digest;
        (bytes32 r, bytes32 s) = vm.signP256(privKey, m);
        uint256 sNum = uint256(s);
        if (sNum > R1_HALF_N) {
            s = bytes32(R1_N - sNum);
        }
        return abi.encodePacked(r, s);
    }

    function _signK1(uint256 privKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privKey, digest);
        uint256 sNum = uint256(s);
        if (sNum > K1_HALF_N) {
            s = bytes32(K1_N - sNum);
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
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
        for (uint256 i; i < len; ++i) cur[i] = leaves[i];
        while (len > 1) {
            uint256 half = len >> 1;
            for (uint256 i; i < half; ++i) {
                cur[i] = keccak256(abi.encodePacked(uint8(0x01), cur[2 * i], cur[2 * i + 1]));
            }
            len = half;
        }
        return cur[0];
    }

    function _merkleRootStreaming(bytes32[] memory leaves, uint8 d) internal pure returns (bytes32) {
        if (d == 0) return leaves[0];
        bytes32[] memory frontier = new bytes32[](d);
        uint256 n = uint256(1) << d;
        for (uint256 j; j < n; ++j) {
            bytes32 node = leaves[j];
            uint256 r = 0;
            uint256 k = j;
            while ((k & 1) == 1) {
                node = keccak256(abi.encodePacked(uint8(0x01), frontier[r], node));
                k >>= 1;
                ++r;
            }
            if (r < d) frontier[r] = node;
            else return node;
        }
        revert("unreachable");
    }

    function _merkleProof(bytes32[] memory leaves, uint16 slotIdx) internal pure returns (bytes32[] memory) {
        uint256 len = leaves.length;
        uint256 d = 0;
        while ((uint256(1) << d) < len) ++d;

        bytes32[] memory proof = new bytes32[](d);
        bytes32[] memory cur = new bytes32[](len);
        for (uint256 i; i < len; ++i) cur[i] = leaves[i];

        uint256 idx = slotIdx;
        for (uint256 r; r < d; ++r) {
            proof[r] = cur[idx ^ 1];
            uint256 half = len >> 1;
            for (uint256 i; i < half; ++i) {
                cur[i] = keccak256(abi.encodePacked(uint8(0x01), cur[2 * i], cur[2 * i + 1]));
            }
            len = half;
            idx >>= 1;
        }
        return proof;
    }

    function _easAtt(bytes memory data) internal view returns (Attestation memory a) {
        a.uid = keccak256(data);
        a.schema = keccak256("DESTA-SLA-V1");
        a.time = uint64(block.timestamp);
        a.revocable = true;
        a.attester = address(this);
        a.data = data;
    }

    function _sortGatewayKeys() internal {
        uint256[3] memory ks = [gwPk1, gwPk2, gwPk3];
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (vm.addr(ks[i]) > vm.addr(ks[j])) {
                    (ks[i], ks[j]) = (ks[j], ks[i]);
                }
            }
        }
        gwPk1 = ks[0];
        gwPk2 = ks[1];
        gwPk3 = ks[2];
    }
}

/// @notice Stateful invariant handler exercising interleaved anchoring, batching, rotation, revocation, slashing, and EAS settlement.
contract DESTAHandler {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    DESTA public immutable desta;
    DESTAEASResolver public immutable resolver;

    bytes32 public rootId;
    bytes32 public curId;
    uint256 public curPk;
    bytes32 public lastHead;
    uint64  public ghostEpoch;
    uint48  public ghostGaps;
    uint40  public ghostExcur;
    bool    public ghostRevoked;
    bool    public ghostSlashed;
    uint256 public rotations;
    bytes32[] internal _lineage;

    constructor(DESTA _desta) {
        desta = _desta;
        resolver = new DESTAEASResolver(_desta, address(this), 9500, 3, 2, 10, address(this));
        curPk = 0x7001;
        (uint256 qx, uint256 qy) = vm.publicKeyP256(curPk);
        rootId = _desta.registerDevice(0x02, 8, false, abi.encodePacked(qx, qy), bytes32("inv-root"), address(this));
        curId = rootId;
        lastHead = keccak256(abi.encodePacked("DESTA_V1", block.chainid, address(_desta), rootId));
        _lineage.push(rootId);
    }

    function lineageLength() external view returns (uint256) {
        return _lineage.length;
    }

    function lineageAt(uint256 idx) external view returns (bytes32) {
        return _lineage[idx];
    }

    function actAnchor(uint16 rawGap, uint16 rawExcur) external {
        if (ghostRevoked || ghostSlashed) return;
        uint32 g = uint32(rawGap) % 257;
        uint32 x = uint32(rawExcur) % (256 - g + 1);
        IDESTA.EpochAttestation memory att = _mkAtt(curId, ghostEpoch + 1, lastHead, g, x);
        desta.anchorEpoch(att, lastHead, _sign(curPk, att), "");
        lastHead = att.stateHead;
        ghostEpoch += 1;
        ghostGaps += g;
        ghostExcur += x;
    }

    function actAnchorBatch(uint8 rawM, bool zeroDefect) external {
        if (ghostRevoked || ghostSlashed) return;
        uint256 m = (uint256(rawM) % 4) + 1;
        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](m);
        bytes[] memory sigs = new bytes[](m);
        bytes[] memory auxs = new bytes[](m);
        bytes32 initHead = lastHead;
        bytes32 prev = lastHead;
        for (uint256 i; i < m; ++i) {
            uint32 g = zeroDefect ? 0 : uint32((i + 1) % 5);
            uint32 x = zeroDefect ? 0 : uint32(i % 2);
            atts[i] = _mkAtt(curId, ghostEpoch + uint64(i + 1), prev, g, x);
            sigs[i] = _sign(curPk, atts[i]);
            auxs[i] = "";
            prev = atts[i].stateHead;
            ghostGaps += g;
            ghostExcur += x;
        }
        desta.anchorEpochBatch(atts, initHead, sigs, auxs);
        lastHead = prev;
        ghostEpoch += uint64(m);
    }

    function actRotate() external {
        if (ghostRevoked || ghostSlashed || rotations >= 64) return;
        uint256 nextPk = curPk + 1;
        (uint256 qx, uint256 qy) = vm.publicKeyP256(nextPk);
        bytes memory newPkEnc = abi.encodePacked(qx, qy);
        bytes32 newSalt = bytes32(rotations + 1);
        bytes32 expNewId = keccak256(
            abi.encodePacked("DESTA_DEV_V1", block.chainid, address(desta), uint8(0x02), keccak256(newPkEnc), newSalt)
        );
        bytes32 rotDig = keccak256(
            abi.encodePacked(
                "\x19\x01",
                desta.domainSeparator(),
                keccak256(abi.encode(desta.KEY_ROTATION_TYPEHASH(), curId, expNewId, ghostEpoch))
            )
        );
        bytes memory dualSig = abi.encode(_signDigest(curPk, rotDig), _signDigest(nextPk, rotDig));
        curId = desta.rotateDeviceKey(curId, 0x02, false, newPkEnc, newSalt, dualSig);
        curPk = nextPk;
        rotations += 1;
        _lineage.push(curId);
    }

    function actRevoke() external {
        if (ghostRevoked || ghostSlashed) return;
        desta.revokeDevice(curId, 0x01, "");
        ghostRevoked = true;
    }

    function actEquivocate() external {
        if (ghostSlashed) return;
        IDESTA.EpochAttestation memory a = _mkAtt(curId, ghostEpoch + 1, lastHead, 0, 0);
        IDESTA.EpochAttestation memory b = _mkAtt(curId, ghostEpoch + 1, lastHead, 1, 0);
        desta.challengeEquivocation(a, _sign(curPk, a), b, _sign(curPk, b));
        ghostSlashed = true;
    }

    function actMintSLA() external {
        Attestation memory a;
        a.attester = address(this);
        a.data = abi.encodePacked(uint8(0x02), abi.encode(curId));
        bool ok = resolver.onAttest(a, 0);
        if (ok) {
            require(!ghostSlashed, "slashed device minted SLA");
        }
    }

    function actSettleFailed() external {
        try resolver.settleFailedWindow(curId) {} catch {}
    }

    function _mkAtt(bytes32 devId, uint64 ep, bytes32 prev, uint32 g, uint32 x)
        internal
        pure
        returns (IDESTA.EpochAttestation memory att)
    {
        bytes32 mr = keccak256(abi.encode("mr", ep, g, x));
        bytes32 bm = keccak256(abi.encode("bm", ep, g));
        bytes32 h = keccak256(abi.encodePacked(prev, ep, mr, bm, x));
        att = IDESTA.EpochAttestation(devId, ep, h, mr, bm, g, x, 0x00, bytes32(0));
    }

    function _sign(uint256 pk, IDESTA.EpochAttestation memory att) internal view returns (bytes memory) {
        bytes32 sh = keccak256(
            abi.encode(
                desta.EPOCH_ATTESTATION_TYPEHASH(),
                att.deviceId, att.epoch, att.stateHead, att.merkleRoot,
                att.bitmaskHash, att.gapCount, att.excursionCount, att.daMode, att.daCommitment
            )
        );
        return _signDigest(pk, keccak256(abi.encodePacked("\x19\x01", desta.domainSeparator(), sh)));
    }

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(pk, digest);
        uint256 sNum = uint256(s);
        if (sNum > R1_HALF_N) s = bytes32(R1_N - sNum);
        return abi.encodePacked(r, s);
    }
}

/// @title DESTAInvariantTest â€” Stateful Foundry Invariant Suite
contract DESTAInvariantTest is Test {
    DESTA internal desta;
    DESTAHandler internal handler;

    function setUp() public {
        desta = new DESTA();
        handler = new DESTAHandler(desta);
        targetContract(address(handler));
    }

    function invariant_StateMatchesGhostAndCheckpointBounds() public view {
        IDESTA.PackedState memory s = desta.getDeviceState(handler.curId());
        assertEq(s.epoch, handler.ghostEpoch());
        assertEq(s.cumulativeGaps, handler.ghostGaps());
        assertEq(s.cumulativeExcursions, handler.ghostExcur());
        assertEq(s.head96, bytes12(handler.lastHead()));

        (uint40 cpEp, uint48 cpGaps, uint40 cpExcur, ) = handler.resolver().lastCkpt(handler.rootId());
        assertLe(cpEp, s.epoch);
        assertLe(cpGaps, s.cumulativeGaps);
        assertLe(cpExcur, s.cumulativeExcursions);
    }

    function invariant_LineageRootAndSlashingPropagation() public view {
        uint256 len = handler.lineageLength();
        bytes32 rootId = handler.rootId();
        bool slashed = handler.ghostSlashed();
        bool revoked = handler.ghostRevoked();

        for (uint256 i; i < len; ++i) {
            bytes32 id = handler.lineageAt(i);
            assertEq(desta.rootOf(id), rootId);
            IDESTA.PackedState memory st = desta.getDeviceState(id);
            assertEq(desta.isLineageSlashed(id), slashed);
            if (slashed) {
                assertTrue((st.cfg & 0x08) != 0);
                assertEq(st.cfg & 0x02, 0);
            } else if (i + 1 < len) {
                assertEq(st.cfg & 0x02, 0);
                assertTrue((st.cfg & 0x04) != 0);
            } else {
                assertEq((st.cfg & 0x02) != 0, !revoked);
            }
        }
    }
}
