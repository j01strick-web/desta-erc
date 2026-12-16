// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {IDESTA} from "../src/interfaces/IDESTA.sol";
import {DESTA} from "../src/DESTA.sol";
import {DESTAEASResolver, Attestation} from "../src/adapters/DESTAEASResolver.sol";
import {MockERC1271Gateway, MockStakingVault} from "./DESTA.t.sol";

/// @notice Faithful minimal EAS core registry modeling EAS's persistent UID storage & resolver hook.
contract BenchmarkEASRegistry {
    struct StoredRecord {
        bytes32 schema;
        address attester;
        uint64  time;
        bool    revocable;
        bytes32 dataHash;
    }

    mapping(bytes32 => address) public schemaResolver;
    mapping(bytes32 => StoredRecord) internal _records;
    uint256 internal _bump;

    event Attested(address indexed recipient, address indexed attester, bytes32 uid, bytes32 indexed schemaUID);

    function registerSchema(bytes32 schemaUID, address resolver) external {
        schemaResolver[schemaUID] = resolver;
    }

    function attest(
        bytes32 schemaUID,
        address recipient,
        bool revocable,
        bytes calldata data
    ) external returns (bytes32 uid) {
        address resolver = schemaResolver[schemaUID];
        require(resolver != address(0), "unknown schema");

        uid = keccak256(abi.encodePacked(schemaUID, recipient, msg.sender, block.timestamp, data, _bump));
        if (_records[uid].schema != bytes32(0)) {
            unchecked { ++_bump; }
            uid = keccak256(abi.encodePacked(schemaUID, recipient, msg.sender, block.timestamp, data, _bump));
        }

        _records[uid] = StoredRecord({
            schema:    schemaUID,
            attester:  msg.sender,
            time:      uint64(block.timestamp),
            revocable: revocable,
            dataHash:  keccak256(data)
        });

        Attestation memory a = Attestation({
            uid:            uid,
            schema:         schemaUID,
            time:           uint64(block.timestamp),
            expirationTime: 0,
            revocationTime: 0,
            refUID:         bytes32(0),
            recipient:      recipient,
            attester:       msg.sender,
            revocable:      revocable,
            data:           data
        });

        bool ok = DESTAEASResolver(resolver).attest(a);
        require(ok, "resolver rejected");

        emit Attested(recipient, msg.sender, uid, schemaUID);
    }
}

/// @notice Measures pure internal STATICCALL gas of Merkle verifiers inside a composable contract frame.
contract InternalProofMeter {
    function measureSample(
        IDESTA desta,
        bytes32 root,
        uint64 epoch,
        uint16 slotIdx,
        bytes16 salt,
        bytes32 sampleHash,
        bytes32[] calldata proof
    ) external view returns (uint256 internalGas) {
        uint256 g0 = gasleft();
        bool ok = desta.verifySampleInclusion(root, epoch, slotIdx, salt, sampleHash, proof);
        internalGas = g0 - gasleft();
        require(ok, "sample proof failed");
    }

    function measureGap(
        IDESTA desta,
        bytes32 root,
        uint64 epoch,
        uint16 slotIdx,
        uint8 reasonCode,
        bytes32[] calldata proof
    ) external view returns (uint256 internalGas) {
        uint256 g0 = gasleft();
        bool ok = desta.verifyGapSentinel(root, epoch, slotIdx, reasonCode, proof);
        internalGas = g0 - gasleft();
        require(ok, "gap proof failed");
    }
}

/// @title DESTABench — Isolated Cold-Storage Post-Fusaka (`osaka`) L1 Transaction Gas Benchmarks
contract DESTABench is Test {
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    uint256 internal constant PK_K1_SINGLE    = 0xB001;
    uint256 internal constant PK_K1_BATCH64   = 0xB002;
    uint256 internal constant PK_R1_SINGLE    = 0xC001;
    uint256 internal constant PK_R1_SHA256    = 0xC002;
    uint256 internal constant PK_R1_BLOB      = 0xC003;
    uint256 internal constant PK_R1_BATCH16   = 0xC004;
    uint256 internal constant PK_R1_BATCH64   = 0xC005;
    uint256 internal constant PK_R1_EQUIV     = 0xC006;
    uint256 internal constant PK_R1_SWAR      = 0xC007;
    uint256 internal constant PK_R1_ROT_OLD   = 0xC008;
    uint256 internal constant PK_R1_ROT_NEW   = 0xC009;
    uint256 internal constant PK_R1_REVOKE    = 0xC00A;
    uint256 internal constant PK_R1_EAS_M1    = 0xC00B;
    uint256 internal constant PK_R1_EAS_M2    = 0xC00C;
    uint256 internal constant PK_R1_FEAS_M1   = 0xC00D;
    uint256 internal constant PK_R1_FEAS_M2   = 0xC00E;
    uint256 internal constant PK_R1_SETTLE    = 0xC00F;
    uint256 internal constant PK_R1_REG_FRESH = 0xC0FF;

    uint256 internal gwPk1 = 0xD001;
    uint256 internal gwPk2 = 0xD002;
    uint256 internal gwPk3 = 0xD003;

    DESTA internal desta;
    DESTAEASResolver internal mockCallerResolver;
    BenchmarkEASRegistry internal easRegistry;
    DESTAEASResolver internal fullEasResolver;
    MockERC1271Gateway internal gateway;
    MockStakingVault internal vault;

    bytes32 internal cachedDomSep;
    bytes32 internal cachedEpTypehash;
    bytes32 internal cachedRotTypehash;
    bytes32 internal cachedRevTypehash;
    bytes32 internal constant SCHEMA_UID = keccak256("DESTA-TELEMETRY-SLA-V1");

    bytes32 internal idK1Single;
    bytes32 internal idK1Batch64;
    bytes32 internal idR1Single;
    bytes32 internal idR1Sha256;
    bytes32 internal idR1Blob;
    bytes32 internal idGwSingle;
    bytes32 internal idR1Batch16;
    bytes32 internal idR1Batch64;
    bytes32 internal idR1Equiv;
    bytes32 internal idR1Swar;
    bytes32 internal idR1RotOld;
    bytes32 internal idR1Revoke;
    bytes32 internal idR1EasM1;
    bytes32 internal idR1EasM2;
    bytes32 internal idR1FullEasM1;
    bytes32 internal idR1FullEasM2;
    bytes32 internal idR1Settle;

    function setUp() public {
        vm.deal(address(this), 100 ether);

        desta = new DESTA();
        cachedDomSep      = desta.domainSeparator();
        cachedEpTypehash  = desta.EPOCH_ATTESTATION_TYPEHASH();
        cachedRotTypehash = desta.KEY_ROTATION_TYPEHASH();
        cachedRevTypehash = desta.DEVICE_REVOCATION_TYPEHASH();

        mockCallerResolver = new DESTAEASResolver(desta, address(this), 9900, 2, 1, 64, address(0));

        easRegistry     = new BenchmarkEASRegistry();
        fullEasResolver = new DESTAEASResolver(desta, address(easRegistry), 9900, 2, 1, 64, address(0));
        easRegistry.registerSchema(SCHEMA_UID, address(fullEasResolver));

        _sortGwKeys();
        gateway = new MockERC1271Gateway(vm.addr(gwPk1), vm.addr(gwPk2), vm.addr(gwPk3));
        vault   = new MockStakingVault(address(desta));

        idK1Single    = desta.registerDevice(0x01, 11, false, abi.encodePacked(vm.addr(PK_K1_SINGLE)),  bytes32("b1"),  address(this));
        idK1Batch64   = desta.registerDevice(0x01, 11, false, abi.encodePacked(vm.addr(PK_K1_BATCH64)), bytes32("b2"),  address(this));
        idR1Single    = _regR1(PK_R1_SINGLE,  11, false, bytes32("b3"),  address(this));
        idR1Sha256    = _regR1(PK_R1_SHA256,  11, true,  bytes32("b4"),  address(this));
        idR1Blob      = _regR1(PK_R1_BLOB,    11, false, bytes32("b5"),  address(this));
        idGwSingle    = desta.registerDevice(0x03, 11, false, abi.encodePacked(address(gateway)),       bytes32("b6"),  address(this));
        idR1Batch16   = _regR1(PK_R1_BATCH16, 11, false, bytes32("b7"),  address(this));
        idR1Batch64   = _regR1(PK_R1_BATCH64, 11, false, bytes32("b8"),  address(this));
        idR1Equiv     = _regR1(PK_R1_EQUIV,   11, false, bytes32("b9"),  address(this));
        idR1Swar      = _regR1(PK_R1_SWAR,    11, false, bytes32("b10"), address(this));
        idR1RotOld    = _regR1(PK_R1_ROT_OLD, 11, false, bytes32("b11"), address(this));
        idR1Revoke    = _regR1(PK_R1_REVOKE,  11, false, bytes32("b12"), address(this));
        idR1EasM1     = _regR1(PK_R1_EAS_M1,  11, false, bytes32("b13"), address(this));
        idR1EasM2     = _regR1(PK_R1_EAS_M2,  11, false, bytes32("b14"), address(this));
        idR1FullEasM1 = _regR1(PK_R1_FEAS_M1, 11, false, bytes32("b15"), address(this));
        idR1FullEasM2 = _regR1(PK_R1_FEAS_M2, 11, false, bytes32("b16"), address(this));
        idR1Settle    = _regR1(PK_R1_SETTLE,  11, false, bytes32("b17"), address(this));

        bytes32 h0M2 = _genesisHead(idR1EasM2);
        IDESTA.EpochAttestation memory aM2 = _buildAtt(
            idR1EasM2, 1, h0M2, keccak256("m2r"), keccak256("m2b"), 4, 0, 0x02, keccak256("m2c")
        );
        desta.anchorEpoch(aM2, h0M2, _signP256(PK_R1_EAS_M2, _attDigest(aM2), false), "");

        bytes32 h0FM2 = _genesisHead(idR1FullEasM2);
        IDESTA.EpochAttestation memory aFM2 = _buildAtt(
            idR1FullEasM2, 1, h0FM2, keccak256("fm2r"), keccak256("fm2b"), 4, 0, 0x02, keccak256("fm2c")
        );
        desta.anchorEpoch(aFM2, h0FM2, _signP256(PK_R1_FEAS_M2, _attDigest(aFM2), false), "");

        bytes32 h0Set = _genesisHead(idR1Settle);
        IDESTA.EpochAttestation memory aSet = _buildAtt(
            idR1Settle, 1, h0Set, keccak256("sr"), keccak256("sb"), 10, 5, 0x02, keccak256("sc")
        );
        desta.anchorEpoch(aSet, h0Set, _signP256(PK_R1_SETTLE, _attDigest(aSet), false), "");
    }

    function test_Bench_01_RegisterDevice_R1() public {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1_REG_FRESH);
        bytes memory cd = abi.encodeCall(
            DESTA.registerDevice,
            (0x02, 11, false, abi.encodePacked(qx, qy), bytes32("fresh-reg"), address(this))
        );
        _measureAndLog("registerDevice (0x02 secp256r1)", address(desta), cd, 0);
    }

    function test_Bench_02_AnchorEpoch_K1_DA02() public {
        bytes32 h0 = _genesisHead(idK1Single);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idK1Single, 1, h0, keccak256("rk1"), keccak256("bk1"), 5, 1, 0x02, keccak256("cidk1")
        );
        bytes memory cd = abi.encodeCall(
            DESTA.anchorEpoch, (att, h0, _signK1(PK_K1_SINGLE, _attDigest(att)), "")
        );
        _measureAndLog("anchorEpoch (0x01 secp256k1, DA 0x02)", address(desta), cd, 2048);
    }

    function test_Bench_03_AnchorEpoch_R1_EIP7951_DA02() public {
        bytes32 h0 = _genesisHead(idR1Single);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Single, 1, h0, keccak256("rr1"), keccak256("br1"), 5, 1, 0x02, keccak256("cidr1")
        );
        bytes memory cd = abi.encodeCall(
            DESTA.anchorEpoch, (att, h0, _signP256(PK_R1_SINGLE, _attDigest(att), false), "")
        );
        _measureAndLog("anchorEpoch (0x02 secp256r1 EIP-7951, DA 0x02)", address(desta), cd, 2048);
    }

    function test_Bench_04_AnchorEpoch_R1_Sha256Wrapper() public {
        bytes32 h0 = _genesisHead(idR1Sha256);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Sha256, 1, h0, keccak256("rsha"), keccak256("bsha"), 5, 1, 0x02, keccak256("cidsha")
        );
        bytes memory cd = abi.encodeCall(
            DESTA.anchorEpoch, (att, h0, _signP256(PK_R1_SHA256, _attDigest(att), true), "")
        );
        _measureAndLog("anchorEpoch (0x02 secp256r1 + SHA-256, DA 0x02)", address(desta), cd, 2048);
    }

    function test_Bench_05_AnchorEpoch_R1_DA03_LateBoundBlob() public {
        bytes32 vB = bytes32(uint256(0x01) << 248 | uint256(uint248(uint256(sha256("peerdas-blob")))));
        bytes32[] memory blobs = new bytes32[](1);
        blobs[0] = vB;
        vm.blobhashes(blobs);

        bytes32 h0 = _genesisHead(idR1Blob);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Blob, 1, h0, keccak256("rblob"), keccak256("bblob"), 5, 1, 0x03, bytes32(0)
        );
        bytes memory cd = abi.encodeCall(
            DESTA.anchorEpoch,
            (att, h0, _signP256(PK_R1_BLOB, _attDigest(att), false), abi.encodePacked(uint8(0), uint32(0)))
        );
        _measureAndLog("anchorEpoch (0x02 secp256r1, DA 0x03 Blob)", address(desta), cd, 2048);
    }

    function test_Bench_06_AnchorEpoch_ERC1271_2of3() public {
        bytes32 h0 = _genesisHead(idGwSingle);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idGwSingle, 1, h0, keccak256("rgw"), keccak256("bgw"), 5, 1, 0x02, keccak256("cidgw")
        );
        bytes32 dig = _attDigest(att);
        bytes memory sig = bytes.concat(_signK1(gwPk1, dig), _signK1(gwPk2, dig));
        bytes memory cd = abi.encodeCall(DESTA.anchorEpoch, (att, h0, sig, ""));
        _measureAndLog("anchorEpoch (0x03 ERC-1271 2-of-3, DA 0x02)", address(desta), cd, 2048);
    }

    function test_Bench_07_AnchorEpochBatch_m16_R1() public {
        bytes memory cd = _buildBatchCalldata(idR1Batch16, PK_R1_BATCH16, true, 16);
        _measureAndLog("anchorEpochBatch (m=16, 0x02 secp256r1)", address(desta), cd, 16 * 2048);
    }

    function test_Bench_08_AnchorEpochBatch_m64_R1() public {
        bytes memory cd = _buildBatchCalldata(idR1Batch64, PK_R1_BATCH64, true, 64);
        _measureAndLog("anchorEpochBatch (m=64, 0x02 secp256r1)", address(desta), cd, 64 * 2048);
    }

    function test_Bench_09_AnchorEpochBatch_m64_K1() public {
        bytes memory cd = _buildBatchCalldata(idK1Batch64, PK_K1_BATCH64, false, 64);
        _measureAndLog("anchorEpochBatch (m=64, 0x01 secp256k1)", address(desta), cd, 64 * 2048);
    }

    function test_Bench_10_ChallengeEquivocation_R1() public {
        bytes32 h0 = _genesisHead(idR1Equiv);
        IDESTA.EpochAttestation memory attA = _buildAtt(
            idR1Equiv, 1, h0, keccak256("eqA"), keccak256("bmA"), 0, 0, 0x00, bytes32(0)
        );
        IDESTA.EpochAttestation memory attB = _buildAtt(
            idR1Equiv, 1, h0, keccak256("eqB"), keccak256("bmB"), 1, 0, 0x00, bytes32(0)
        );
        bytes memory cd = abi.encodeCall(
            DESTA.challengeEquivocation,
            (
                attA,
                _signP256(PK_R1_EQUIV, _attDigest(attA), false),
                attB,
                _signP256(PK_R1_EQUIV, _attDigest(attB), false)
            )
        );
        _measureAndLog("challengeEquivocation (2x 0x02 secp256r1)", address(desta), cd, 0);
    }

    function test_Bench_11_ChallengeBitmaskFraud_SWAR_N2048() public {
        bytes memory bm = new bytes(256);
        for (uint256 i; i < 256; ++i) bm[i] = 0xFF;
        bytes32 h0 = _genesisHead(idR1Swar);
        IDESTA.EpochAttestation memory dishonest = _buildAtt(
            idR1Swar, 1, h0, keccak256("swarR"), keccak256(bm), 7, 0, 0x00, bytes32(0)
        );
        bytes32[] memory emptyProof = new bytes32[](0);
        bytes memory cd = abi.encodeCall(
            DESTA.challengeBitmaskFraud,
            (dishonest, _signP256(PK_R1_SWAR, _attDigest(dishonest), false), bm, 0, "", emptyProof)
        );
        _measureAndLog("challengeBitmaskFraud (SWAR, N=2048)", address(desta), cd, 0);
    }

    function test_Bench_12_RotateDeviceKey_DualSig_R1() public {
        (uint256 qxNew, uint256 qyNew) = vm.publicKeyP256(PK_R1_ROT_NEW);
        bytes memory newPkEnc = abi.encodePacked(qxNew, qyNew);
        bytes32 newSalt = bytes32("rot-bench-new");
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
        bytes32 rotDig = keccak256(
            abi.encodePacked(
                "\x19\x01",
                cachedDomSep,
                keccak256(abi.encode(cachedRotTypehash, idR1RotOld, expectedNewId, uint64(0)))
            )
        );
        bytes memory dualSig = abi.encode(
            _signP256(PK_R1_ROT_OLD, rotDig, false),
            _signP256(PK_R1_ROT_NEW, rotDig, false)
        );
        bytes memory cd = abi.encodeCall(
            DESTA.rotateDeviceKey, (idR1RotOld, 0x02, false, newPkEnc, newSalt, dualSig)
        );
        _measureAndLog("rotateDeviceKey (dual-sig 0x02 secp256r1)", address(desta), cd, 0);
    }

    function test_Bench_13_RevokeDevice_SelfSig_R1() public {
        bytes32 revDig = keccak256(
            abi.encodePacked(
                "\x19\x01",
                cachedDomSep,
                keccak256(abi.encode(cachedRevTypehash, idR1Revoke, uint8(0x01), uint64(0)))
            )
        );
        bytes memory cd = abi.encodeCall(
            DESTA.revokeDevice, (idR1Revoke, 0x01, _signP256(PK_R1_REVOKE, revDig, false))
        );
        _measureAndLog("revokeDevice (self-signed 0x02 secp256r1)", address(desta), cd, 0);
    }

    function test_Bench_14_VerifySampleAndGapProofs_Depth11() public {
        bytes32[] memory proof = new bytes32[](11);
        for (uint256 i; i < 11; ++i) proof[i] = keccak256(abi.encode("sib", i));

        bytes16 salt = bytes16(keccak256("s"));
        bytes32 sh = keccak256("x");
        bytes32 curSample = keccak256(abi.encodePacked(uint8(0x00), uint64(1), uint16(42), salt, sh));
        bytes32 curGap = keccak256(abi.encodePacked(uint8(0x02), uint64(1), uint16(42), uint8(0x01)));
        uint16 idx = 42;
        for (uint256 r; r < 11; ++r) {
            if (((idx >> r) & 1) == 0) {
                curSample = keccak256(abi.encodePacked(uint8(0x01), curSample, proof[r]));
                curGap    = keccak256(abi.encodePacked(uint8(0x01), curGap, proof[r]));
            } else {
                curSample = keccak256(abi.encodePacked(uint8(0x01), proof[r], curSample));
                curGap    = keccak256(abi.encodePacked(uint8(0x01), proof[r], curGap));
            }
        }

        InternalProofMeter meter = new InternalProofMeter();
        uint256 intSample = meter.measureSample(desta, curSample, 1, 42, salt, sh, proof);
        uint256 intGap    = meter.measureGap(desta, curGap, 1, 42, 0x01, proof);
        console2.log(
            string.concat(
                "verifySampleInclusion_internal_STATICCALL (d=11) | internal_gas=", vm.toString(intSample)
            )
        );
        console2.log(
            string.concat(
                "verifyGapSentinel_internal_STATICCALL (d=11) | internal_gas=", vm.toString(intGap)
            )
        );

        bytes memory cdSample = abi.encodeCall(
            DESTA.verifySampleInclusion, (curSample, 1, 42, salt, sh, proof)
        );
        _measureAndLog("verifySampleInclusion (d=11, standalone L1 tx)", address(desta), cdSample, 0);

        bytes memory cdGap = abi.encodeCall(
            DESTA.verifyGapSentinel, (curGap, 1, 42, 0x01, proof)
        );
        _measureAndLog("verifyGapSentinel (d=11, standalone L1 tx)", address(desta), cdGap, 0);
    }

    function test_Bench_15_EASResolver_Mode01_ResolverOnly() public {
        bytes32 h0 = _genesisHead(idR1EasM1);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1EasM1, 1, h0, keccak256("em1r"), keccak256("em1b"), 2, 0, 0x02, keccak256("em1c")
        );
        bytes memory payload = abi.encodePacked(
            uint8(0x01), abi.encode(att, h0, _signP256(PK_R1_EAS_M1, _attDigest(att), false), bytes(""))
        );
        bytes memory cd = abi.encodeCall(DESTAEASResolver.onAttest, (_easAtt(payload), 0));
        _measureAndLog("DESTAEASResolver.onAttest Mode 0x01 (resolver-only)", address(mockCallerResolver), cd, 0);
    }

    function test_Bench_16_EASResolver_Mode02_ResolverOnly() public {
        bytes memory payload = abi.encodePacked(uint8(0x02), abi.encode(idR1EasM2));
        bytes memory cd = abi.encodeCall(DESTAEASResolver.onAttest, (_easAtt(payload), 0));
        _measureAndLog("DESTAEASResolver.onAttest Mode 0x02 (resolver-only)", address(mockCallerResolver), cd, 0);
    }

    function test_Bench_17_FullEAS_EndToEnd_Mode01() public {
        bytes32 h0 = _genesisHead(idR1FullEasM1);
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1FullEasM1, 1, h0, keccak256("fem1r"), keccak256("fem1b"), 2, 0, 0x02, keccak256("fem1c")
        );
        bytes memory dataM1 = abi.encodePacked(
            uint8(0x01), abi.encode(att, h0, _signP256(PK_R1_FEAS_M1, _attDigest(att), false), bytes(""))
        );
        bytes memory cdM1 = abi.encodeCall(
            BenchmarkEASRegistry.attest, (SCHEMA_UID, address(this), true, dataM1)
        );
        _measureAndLog("Full EAS.attest + Resolver Mode 0x01 (incl. EAS SSTORE)", address(easRegistry), cdM1, 0);
    }

    function test_Bench_18_FullEAS_EndToEnd_Mode02() public {
        bytes memory dataM2 = abi.encodePacked(uint8(0x02), abi.encode(idR1FullEasM2));
        bytes memory cdM2 = abi.encodeCall(
            BenchmarkEASRegistry.attest, (SCHEMA_UID, address(this), true, dataM2)
        );
        _measureAndLog("Full EAS.attest + Resolver Mode 0x02 (incl. EAS SSTORE)", address(easRegistry), cdM2, 0);
    }

    function test_Bench_19_EASResolver_SettleFailedWindow() public {
        bytes memory cd = abi.encodeCall(DESTAEASResolver.settleFailedWindow, (idR1Settle));
        _measureAndLog("DESTAEASResolver.settleFailedWindow", address(mockCallerResolver), cd, 0);
    }

    function test_Bench_20_ChallengeEquivocation_Depth64_O1() public {
        uint256 curPk = 0xC100;
        bytes32 rootId = _regR1(curPk, 11, false, bytes32("b20-root"), address(this));
        bytes32 curId = rootId;
        for (uint256 hop = 1; hop <= 64; ++hop) {
            uint256 nextPk = curPk + 1;
            (uint256 qxNew, uint256 qyNew) = vm.publicKeyP256(nextPk);
            bytes memory newPkEnc = abi.encodePacked(qxNew, qyNew);
            bytes32 newSalt = bytes32(hop);
            bytes32 expNewId = keccak256(
                abi.encodePacked("DESTA_DEV_V1", block.chainid, address(desta), uint8(0x02), keccak256(newPkEnc), newSalt)
            );
            bytes32 rotDig = keccak256(
                abi.encodePacked("\x19\x01", cachedDomSep, keccak256(abi.encode(cachedRotTypehash, curId, expNewId, uint64(0))))
            );
            bytes memory dualSig = abi.encode(_signP256(curPk, rotDig, false), _signP256(nextPk, rotDig, false));
            curId = desta.rotateDeviceKey(curId, 0x02, false, newPkEnc, newSalt, dualSig);
            curPk = nextPk;
        }
        bytes32 h0 = _genesisHead(rootId);
        IDESTA.EpochAttestation memory attA = _buildAtt(rootId, 1, h0, keccak256("d64A"), keccak256("bmA"), 0, 0, 0x00, bytes32(0));
        IDESTA.EpochAttestation memory attB = _buildAtt(curId,  1, h0, keccak256("d64A"), keccak256("bmA"), 0, 0, 0x00, bytes32(0));
        bytes memory cd = abi.encodeCall(
            DESTA.challengeEquivocation,
            (attA, _signP256(0xC100, _attDigest(attA), false), attB, _signP256(curPk, _attDigest(attB), false))
        );
        _measureAndLog("challengeEquivocation (depth=64, O(1) lineage)", address(desta), cd, 0);
    }

    function _measureAndLog(
        string memory label,
        address target,
        bytes memory cd,
        uint256 totalSamples
    ) internal {
        // Under `isolate = true` in foundry.toml, `target.call(cd)` runs as a standalone
        // top-level L1 transaction with cold EIP-2929 storage, 21,000 base gas, and EIP-7623
        // calldata-floor metering. `vm.lastCallGas().gasTotalUsed` reports that exact L1 tx gas.
        (bool ok, ) = target.call(cd);
        Vm.Gas memory g = vm.lastCallGas();
        require(ok, "benchmark call reverted");

        uint256 zeroBytes;
        uint256 nzBytes;
        for (uint256 i; i < cd.length; ++i) {
            if (cd[i] == 0) ++zeroBytes;
            else ++nzBytes;
        }

        uint256 intrinsic2028 = 21_000 + (4 * zeroBytes + 16 * nzBytes);
        uint256 floor7623     = 21_000 + 10 * (zeroBytes + 4 * nzBytes);
        uint256 l1TxGas       = uint256(g.gasTotalUsed);
        uint256 execPart      = l1TxGas > intrinsic2028 ? l1TxGas - intrinsic2028 : 0;

        if (totalSamples > 0) {
            uint256 perSampleX100 = (l1TxGas * 100) / totalSamples;
            console2.log(
                string.concat(
                    label,
                    " | L1_tx_gas=", vm.toString(l1TxGas),
                    " | exec=", vm.toString(execPart),
                    " | calldata_B=", vm.toString(cd.length),
                    " | floor7623=", vm.toString(floor7623),
                    " | gas_per_sample_x100=", vm.toString(perSampleX100)
                )
            );
        } else {
            console2.log(
                string.concat(
                    label,
                    " | L1_tx_gas=", vm.toString(l1TxGas),
                    " | exec=", vm.toString(execPart),
                    " | calldata_B=", vm.toString(cd.length),
                    " | floor7623=", vm.toString(floor7623)
                )
            );
        }
    }

    function _buildBatchCalldata(
        bytes32 devId,
        uint256 pk,
        bool isR1,
        uint256 m
    ) internal view returns (bytes memory) {
        bytes32 h0 = _genesisHead(devId);
        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](m);
        bytes[] memory sigs = new bytes[](m);
        bytes[] memory auxs = new bytes[](m);

        bytes32 prev = h0;
        for (uint256 i; i < m; ++i) {
            atts[i] = _buildAtt(
                devId,
                uint64(i + 1),
                prev,
                keccak256(abi.encode("br", i)),
                keccak256(abi.encode("bb", i)),
                uint32(i % 7),
                uint32(i % 2),
                0x02,
                keccak256(abi.encode("bc", i))
            );
            bytes32 dig = _attDigest(atts[i]);
            sigs[i] = isR1 ? _signP256(pk, dig, false) : _signK1(pk, dig);
            auxs[i] = "";
            prev = atts[i].stateHead;
        }
        return abi.encodeCall(DESTA.anchorEpochBatch, (atts, h0, sigs, auxs));
    }

    function _regR1(
        uint256 pk,
        uint8 log2Window,
        bool rehashSha256,
        bytes32 salt,
        address admin
    ) internal returns (bytes32) {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(pk);
        return desta.registerDevice(0x02, log2Window, rehashSha256, abi.encodePacked(qx, qy), salt, admin);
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
                cachedEpTypehash,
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
        return keccak256(abi.encodePacked("\x19\x01", cachedDomSep, structHash));
    }

    function _signP256(uint256 pk, bytes32 digest, bool rehashSha256) internal pure returns (bytes memory) {
        bytes32 m = rehashSha256 ? sha256(abi.encodePacked(digest)) : digest;
        (bytes32 r, bytes32 s) = vm.signP256(pk, m);
        uint256 sNum = uint256(s);
        if (sNum > R1_HALF_N) s = bytes32(R1_N - sNum);
        return abi.encodePacked(r, s);
    }

    function _signK1(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        uint256 sNum = uint256(s);
        if (sNum > K1_HALF_N) {
            s = bytes32(K1_N - sNum);
            v = v == 27 ? 28 : 27;
        }
        return abi.encodePacked(r, s, v);
    }

    function _easAtt(bytes memory data) internal view returns (Attestation memory a) {
        a.uid = keccak256(data);
        a.schema = SCHEMA_UID;
        a.time = uint64(block.timestamp);
        a.revocable = true;
        a.attester = address(this);
        a.data = data;
    }

    function _sortGwKeys() internal {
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
