// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {Test, console2} from "forge-std/Test.sol";
import {IDESTA} from "../src/interfaces/IDESTA.sol";
import {DESTA} from "../src/DESTA.sol";
import {DESTAEASResolver} from "../src/adapters/DESTAEASResolver.sol";

/// @notice Self-contained 2-of-3 secp256k1 ERC-1271 gateway for isolated cold-storage benchmarks.
contract BenchERC1271Gateway {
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

/// @title DESTABench — Isolated Cold-Storage L1 Gas Benchmarks (Fusaka / EIP-7951 / EIP-7623)
/// @notice Registers all devices in setUp() so every test_* begins with a cleared EIP-2929
///         storage access list, reporting exact cold-storage execution + L1 total tx gas.
contract DESTABench is Test {
    uint256 internal constant K1_N =
        0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    uint256 internal constant K1_HALF_N =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 internal constant R1_N =
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551;
    uint256 internal constant R1_HALF_N =
        0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8;

    uint256 internal constant PK_K1     = 0xA11CE01;
    uint256 internal constant PK_R1     = 0xB0B0002;
    uint256 internal constant PK_R1_NEW = 0xB0B0003;
    uint256 internal constant PK_GW0    = 0xC001001;
    uint256 internal constant PK_GW1    = 0xC001002;
    uint256 internal constant PK_GW2    = 0xC001003;

    DESTA internal desta;
    DESTAEASResolver internal resolver;
    BenchERC1271Gateway internal gateway;

    address internal admin = makeAddr("bench-admin");

    bytes32 internal domSep;
    bytes32 internal attTypeHash;
    bytes32 internal rotTypeHash;

    bytes32 internal idK1;
    bytes32 internal h0K1;

    bytes32 internal idR1Raw;
    bytes32 internal h0R1Raw;

    bytes32 internal idR1Sha;
    bytes32 internal h0R1Sha;

    bytes32 internal idGw;
    bytes32 internal h0Gw;

    bytes32 internal idEasSla;
    bytes32 internal h0EasSla;

    function setUp() public {
        desta = new DESTA();
        // Set eas = address(this) so cold resolver benchmark calls succeed without vm.prank
        resolver = new DESTAEASResolver(desta, address(this), 9900);
        gateway = new BenchERC1271Gateway(vm.addr(PK_GW0), vm.addr(PK_GW1), vm.addr(PK_GW2));

        domSep = desta.domainSeparator();
        attTypeHash = desta.EPOCH_ATTESTATION_TYPEHASH();
        rotTypeHash = desta.KEY_ROTATION_TYPEHASH();

        idK1 = desta.registerDevice(
            0x01, 11, false, abi.encodePacked(vm.addr(PK_K1)), bytes32("COLD-K1"), admin
        );
        h0K1 = _genesisHead(idK1);

        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1);
        bytes memory pkR1 = abi.encodePacked(qx, qy);

        idR1Raw = desta.registerDevice(0x02, 11, false, pkR1, bytes32("COLD-R1-RAW"), admin);
        h0R1Raw = _genesisHead(idR1Raw);

        idR1Sha = desta.registerDevice(0x02, 11, true, pkR1, bytes32("COLD-R1-SHA"), admin);
        h0R1Sha = _genesisHead(idR1Sha);

        idGw = desta.registerDevice(
            0x03, 11, false, abi.encodePacked(address(gateway)), bytes32("COLD-GW"), admin
        );
        h0Gw = _genesisHead(idGw);

        // Pre-anchor Epoch 1 on idEasSla in setUp so Mode 0x02 SLA test starts 100% cold
        idEasSla = desta.registerDevice(0x02, 11, false, pkR1, bytes32("COLD-EAS-SLA"), admin);
        h0EasSla = _genesisHead(idEasSla);
        IDESTA.EpochAttestation memory ep1 = _buildAtt(
            idEasSla, 1, h0EasSla, keccak256("SLA-R1"), keccak256("SLA-B1"), 5, 0x02, keccak256("CID-SLA1")
        );
        desta.anchorEpoch(ep1, h0EasSla, _signP256(PK_R1, _attDigest(ep1), false), "");
    }

    // =========================================================================
    // Table III Cold-Storage L1 Benchmarks
    // =========================================================================

    function test_Bench_01_RegisterDevice_Secp256r1() public {
        (uint256 qx, uint256 qy) = vm.publicKeyP256(PK_R1_NEW);
        bytes memory callData = abi.encodeCall(
            desta.registerDevice,
            (0x02, 11, false, abi.encodePacked(qx, qy), bytes32("FRESH-REG"), admin)
        );
        _logTx("registerDevice (0x02 secp256r1)", address(desta), callData);
    }

    function test_Bench_02_AnchorEpoch_Secp256k1_CIDv1() public {
        IDESTA.EpochAttestation memory att = _buildAtt(
            idK1, 1, h0K1, keccak256("R1"), keccak256("B1"), 4, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signK1(PK_K1, _attDigest(att));
        bytes memory callData = abi.encodeCall(desta.anchorEpoch, (att, h0K1, sig, bytes("")));
        _logTx("anchorEpoch (0x01 secp256k1, DA 0x02)", address(desta), callData);
    }

    function test_Bench_03_AnchorEpoch_Secp256r1_EIP7951_CIDv1() public {
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("R1"), keccak256("B1"), 7, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);
        bytes memory callData = abi.encodeCall(desta.anchorEpoch, (att, h0R1Raw, sig, bytes("")));
        _logTx("anchorEpoch (0x02 secp256r1 EIP-7951, DA 0x02)", address(desta), callData);
    }

    function test_Bench_04_AnchorEpoch_Secp256r1_Sha256Rehash_CIDv1() public {
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Sha, 1, h0R1Sha, keccak256("R1"), keccak256("B1"), 7, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), true);
        bytes memory callData = abi.encodeCall(desta.anchorEpoch, (att, h0R1Sha, sig, bytes("")));
        _logTx("anchorEpoch (0x02 secp256r1 + SHA256, DA 0x02)", address(desta), callData);
    }

    function test_Bench_05_AnchorEpoch_Secp256r1_EIP4844Blob() public {
        bytes32 vB = bytes32(
            (uint256(0x01) << 248) | (uint256(keccak256("BENCH-BLOB-0")) & ((uint256(1) << 248) - 1))
        );
        bytes32[] memory hashes = new bytes32[](1);
        hashes[0] = vB;
        vm.blobhashes(hashes);

        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("R1"), keccak256("B1"), 7, 0x03, bytes32(0)
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);
        bytes memory daAux = abi.encodePacked(uint8(0), uint32(1024));
        bytes memory callData = abi.encodeCall(desta.anchorEpoch, (att, h0R1Raw, sig, daAux));
        _logTx("anchorEpoch (0x02 secp256r1, DA 0x03 EIP-4844)", address(desta), callData);
    }

    function test_Bench_06_AnchorEpoch_ERC1271_2of3_CIDv1() public {
        IDESTA.EpochAttestation memory att = _buildAtt(
            idGw, 1, h0Gw, keccak256("R1"), keccak256("B1"), 0, 0x02, keccak256("CID1")
        );
        bytes memory sig = abi.encodePacked(_signK1(PK_GW0, _attDigest(att)), _signK1(PK_GW1, _attDigest(att)));
        bytes memory callData = abi.encodeCall(desta.anchorEpoch, (att, h0Gw, sig, bytes("")));
        _logTx("anchorEpoch (0x03 ERC-1271 2-of-3, DA 0x02)", address(desta), callData);
    }

    function test_Bench_07_AnchorEpochBatch_16_Secp256r1() public {
        _runBatchBench("anchorEpochBatch (m=16, 0x02 secp256r1)", idR1Raw, h0R1Raw, 16, true);
    }

    function test_Bench_08_AnchorEpochBatch_64_Secp256r1() public {
        _runBatchBench("anchorEpochBatch (m=64, 0x02 secp256r1)", idR1Raw, h0R1Raw, 64, true);
    }

    function test_Bench_09_AnchorEpochBatch_64_Secp256k1() public {
        _runBatchBench("anchorEpochBatch (m=64, 0x01 secp256k1)", idK1, h0K1, 64, false);
    }

    function test_Bench_10_ChallengeEquivocation_Secp256r1() public {
        IDESTA.EpochAttestation memory a = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("VIEW-A"), keccak256("B1"), 0, 0x02, keccak256("CID-A")
        );
        IDESTA.EpochAttestation memory b = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("VIEW-B"), keccak256("B1"), 0, 0x02, keccak256("CID-B")
        );
        bytes memory sigA = _signP256(PK_R1, _attDigest(a), false);
        bytes memory sigB = _signP256(PK_R1, _attDigest(b), false);
        bytes memory callData = abi.encodeCall(desta.challengeEquivocation, (a, sigA, b, sigB));
        _logTx("challengeEquivocation (2x 0x02 secp256r1)", address(desta), callData);
    }

    function test_Bench_11_ChallengeBitmaskFraud_Popcount_N2048() public {
        bytes memory bm = new bytes(256); // 2048 bits: 10 zero bits -> 10 true gaps
        for (uint256 i = 0; i < 256; i++) bm[i] = 0xff;
        for (uint256 g = 0; g < 10; g++) bm[g] = 0xfe;

        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("R1"), keccak256(bm), 0, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);
        bytes memory callData = abi.encodeCall(
            desta.challengeBitmaskFraud, (att, sig, bm, 0, bytes(""), new bytes32[](0))
        );
        _logTx("challengeBitmaskFraud (popcount, N=2048)", address(desta), callData);
    }

    function test_Bench_12_RotateDeviceKey_DualSig_Secp256r1() public {
        (uint256 newQx, uint256 newQy) = vm.publicKeyP256(PK_R1_NEW);
        bytes memory newPkEnc = abi.encodePacked(newQx, newQy);
        bytes32 newSalt = bytes32("COLD-ROT-NEW");
        bytes32 expectedNewId = keccak256(
            abi.encodePacked("DESTA_DEV_V1", block.chainid, address(desta), uint8(0x02), keccak256(newPkEnc), newSalt)
        );
        bytes32 rotDigest = keccak256(
            abi.encodePacked(
                bytes2(0x1901),
                domSep,
                keccak256(abi.encode(rotTypeHash, idR1Raw, expectedNewId, uint64(0)))
            )
        );
        bytes memory dualSig = abi.encode(
            _signP256(PK_R1, rotDigest, false),
            _signP256(PK_R1_NEW, rotDigest, false)
        );
        bytes memory callData = abi.encodeCall(
            desta.rotateDeviceKey, (idR1Raw, 0x02, false, newPkEnc, newSalt, dualSig)
        );
        _logTx("rotateDeviceKey (dual-sig 0x02 secp256r1)", address(desta), callData);
    }

    function test_Bench_13_VerifySampleAndGap_Depth11_Pure() public {
        uint64 epoch = 42;
        uint16 slot = 1337;
        bytes16 salt = bytes16(keccak256("s-1337"));
        bytes32 sampleHash = keccak256("sample-1337");

        bytes32[] memory proof = new bytes32[](11);
        for (uint256 i = 0; i < 11; i++) proof[i] = keccak256(abi.encode("sib", i));

        bytes32 sampleRoot = _foldProof(
            keccak256(abi.encodePacked(uint8(0x00), epoch, slot, salt, sampleHash)), slot, proof
        );
        bytes32 gapRoot = _foldProof(
            keccak256(abi.encodePacked(uint8(0x02), epoch, slot, uint8(0x01))), slot, proof
        );

        bytes memory cdSample = abi.encodeCall(
            desta.verifySampleInclusion, (sampleRoot, epoch, slot, salt, sampleHash, proof)
        );
        (uint256 exSample, , ) = _measureColdL1Tx(address(desta), cdSample);
        console2.log(
            string.concat("BENCH | verifySampleInclusion (d=11, pure) | exec=", vm.toString(exSample))
        );

        bytes memory cdGap = abi.encodeCall(
            desta.verifyGapSentinel, (gapRoot, epoch, slot, uint8(0x01), proof)
        );
        (uint256 exGap, , ) = _measureColdL1Tx(address(desta), cdGap);
        console2.log(
            string.concat("BENCH | verifyGapSentinel (d=11, pure)     | exec=", vm.toString(exGap))
        );
    }

    function test_Bench_14_EASResolver_Mode01_Sync() public {
        IDESTA.EpochAttestation memory att = _buildAtt(
            idR1Raw, 1, h0R1Raw, keccak256("R1"), keccak256("B1"), 5, 0x02, keccak256("CID1")
        );
        bytes memory sig = _signP256(PK_R1, _attDigest(att), false);
        DESTAEASResolver.Attestation memory aSync = _makeEasAtt(
            abi.encodePacked(uint8(0x01), abi.encode(att, h0R1Raw, sig, bytes("")))
        );
        bytes memory cdSync = abi.encodeCall(resolver.onAttest, (aSync, 0));
        _logTx("DESTAEASResolver.onAttest (Mode 0x01 sync)", address(resolver), cdSync);
    }

    function test_Bench_15_EASResolver_Mode02_SLA() public {
        DESTAEASResolver.Attestation memory aSla = _makeEasAtt(abi.encodePacked(uint8(0x02), idEasSla));
        bytes memory cdSla = abi.encodeCall(resolver.onAttest, (aSla, 0));
        _logTx("DESTAEASResolver.onAttest (Mode 0x02 SLA)", address(resolver), cdSla);
    }

    // =========================================================================
    // Measurement & Crypto Helpers
    // =========================================================================

    function _runBatchBench(
        string memory label,
        bytes32 devId,
        bytes32 initHead,
        uint256 m,
        bool useP256
    ) internal {
        IDESTA.EpochAttestation[] memory atts = new IDESTA.EpochAttestation[](m);
        bytes[] memory sigs = new bytes[](m);
        bytes[] memory daAuxs = new bytes[](m);

        bytes32 rolling = initHead;
        for (uint256 i = 0; i < m; i++) {
            uint64 ep = uint64(i + 1);
            atts[i] = _buildAtt(
                devId,
                ep,
                rolling,
                keccak256(abi.encode("R", ep)),
                keccak256(abi.encode("B", ep)),
                uint32(i % 5),
                0x02,
                keccak256(abi.encode("CID", ep))
            );
            bytes32 d = _attDigest(atts[i]);
            sigs[i] = useP256 ? _signP256(PK_R1, d, false) : _signK1(PK_K1, d);
            daAuxs[i] = "";
            rolling = atts[i].stateHead;
        }

        bytes memory callData = abi.encodeCall(desta.anchorEpochBatch, (atts, initHead, sigs, daAuxs));
        (uint256 execGas, uint256 l1TotalGas, uint256 cdLen) = _measureColdL1Tx(address(desta), callData);
        console2.log(
            string.concat(
                "BENCH | ", label,
                " | L1_total=", vm.toString(l1TotalGas),
                " | per_ep=", vm.toString(l1TotalGas / m),
                " | exec=", vm.toString(execGas),
                " | cdBytes=", vm.toString(cdLen)
            )
        );
    }

    function _logTx(string memory label, address target, bytes memory callData) internal {
        (uint256 execGas, uint256 l1TotalGas, uint256 cdLen) = _measureColdL1Tx(target, callData);
        console2.log(
            string.concat(
                "BENCH | ", label,
                " | L1_total=", vm.toString(l1TotalGas),
                " | exec=", vm.toString(execGas),
                " | cdBytes=", vm.toString(cdLen)
            )
        );
    }

    function _measureColdL1Tx(address target, bytes memory callData)
        internal
        returns (uint256 execGas, uint256 l1TotalGas, uint256 calldataBytes)
    {
        // Warm ONLY target address (matching EIP-2929 tx.to pre-warming);
        // all storage slots of target remain 100% cold.
        require(target.code.length > 0, "no code");

        bool ok;
        uint256 gBefore;
        uint256 gAfter;
        assembly ("memory-safe") {
            let ptr := add(callData, 0x20)
            let len := mload(callData)
            gBefore := gas()
            ok := call(gas(), target, 0, ptr, len, 0, 0)
            gAfter := gas()
        }
        require(ok, "bench call reverted");

        // Subtract warm CALL opcode cost (100 gas) + assembly wrapper ops (~14 gas)
        uint256 raw = gBefore - gAfter;
        execGas = raw > 114 ? raw - 114 : raw;

        calldataBytes = callData.length;
        (uint256 eip2028, uint256 eip7623Floor) = _intrinsicGas(callData);
        uint256 standardTotal = 21_000 + eip2028 + execGas;
        l1TotalGas = standardTotal > eip7623Floor ? standardTotal : eip7623Floor;
    }

    function _intrinsicGas(bytes memory data)
        internal
        pure
        returns (uint256 eip2028, uint256 eip7623Floor)
    {
        uint256 z = 0;
        uint256 nz = 0;
        uint256 len = data.length;
        for (uint256 i = 0; i < len; ) {
            if (data[i] == 0) {
                unchecked { ++z; }
            } else {
                unchecked { ++nz; }
            }
            unchecked { ++i; }
        }
        eip2028 = 4 * z + 16 * nz;
        eip7623Floor = 21_000 + 10 * (z + 4 * nz);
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
                attTypeHash,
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
        return keccak256(abi.encodePacked(bytes2(0x1901), domSep, structHash));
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