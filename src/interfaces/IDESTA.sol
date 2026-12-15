// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

/// @title IDESTA — Deterministic Edge-State and Hardware Telemetry Attestations
/// @notice Minimal, curve-agile ERC interface for gap-evident, O(1)-storage hardware telemetry anchoring.
interface IDESTA {
    // =========================================================================
    // Canonical Structs
    // =========================================================================

    /// @notice Eight-field EIP-712 signed epoch commitment payload.
    struct EpochAttestation {
        bytes32 deviceId;      // Domain-separated device identifier (Eq. 14)
        uint64  epoch;         // Strictly monotonic epoch index (e = e_prev + 1)
        bytes32 stateHead;     // Rolling chain head h_e recomputed onchain from h_prev
        bytes32 merkleRoot;    // Positional salted Merkle root R_e (tags 0x00/0x01/0x02)
        bytes32 bitmaskHash;   // Keccak256(B_e) over packed MSB-first presence bitmask
        uint32  gapCount;      // g_e = N - popcount(B_e), bounded by 0 <= g_e <= N
        uint8   daMode;        // 0x00=None, 0x01=Calldata, 0x02=CIDv1, 0x03=EIP4844Blob
        bytes32 daCommitment;  // Payload digest, CIDv1 multihash, or versioned blob hash v_B
    }

    /// @notice Single-word 256-bit packed onchain continuity state per device.
    /// @dev cfg bit layout:
    ///      [0]     = rehashSha256 (Mode 0x02 SHA-256 wrapper before EIP-7951)
    ///      [1]     = active
    ///      [2]     = rotated
    ///      [3]     = slashed
    ///      [8..12] = log2(N) window exponent d in [0, 16]
    ///      [16..23]= alg (0x01=secp256k1, 0x02=secp256r1, 0x03=ERC-1271)
    ///      [24..31]= reserved
    struct PackedState {
        bytes12 head96;         // MSB_96(h_e) truncated rolling chain head
        uint64  epoch;          // Latest anchored monotonic epoch counter
        uint64  cumulativeGaps; // Cumulative unattested slots Gamma_e across [1..e]
        uint32  cfg;            // Packed configuration, curve mode, and terminal status flags
    }

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error DeviceAlreadyRegistered(bytes32 deviceId);
    error DeviceUnknown(bytes32 deviceId);
    error DeviceInactive(bytes32 deviceId);
    error InvalidSchemeOrKey(uint8 alg);
    error InvalidWindowExponent(uint8 log2Window);
    error InvalidEpochSequence(uint64 expected, uint64 provided);
    error InvalidChainLink(bytes12 expectedHead96, bytes12 providedHead96);
    error InvalidStateHead(bytes32 expected, bytes32 provided);
    error InvalidGapCount(uint32 gapCount, uint32 windowSize);
    error InvalidDACommitment(uint8 daMode, bytes32 expected, bytes32 actual);
    error InvalidSignature(bytes32 deviceId, uint8 alg);
    error InvalidBitmaskLength(uint256 expected, uint256 provided);
    error EmptyBatch();
    error ArrayLengthMismatch();
    error Unauthorized();
    error FraudProofInvalid();

    // =========================================================================
    // Indexable Events
    // =========================================================================

    event DeviceRegistered(
        bytes32 indexed deviceId,
        uint8 alg,
        uint8 log2Window,
        bytes pkEncoded,
        address admin
    );

    event EpochAnchored(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        bytes32 stateHead,
        bytes32 merkleRoot,
        bytes32 bitmaskHash,
        uint32 gapCount,
        uint8 daMode,
        bytes32 resolvedDaPtr
    );

    event DeviceKeyRotated(
        bytes32 indexed oldId,
        bytes32 indexed newId,
        uint64 rotEpoch
    );

    event DeviceRevoked(
        bytes32 indexed deviceId,
        uint8 reasonCode,
        uint64 finalEpoch
    );

    /// @dev fraudType: 0x01=split-view equivocation, 0x02=bitmask popcount mismatch, 0x03=leaf-tag mismatch
    event DeviceSlashed(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        uint8 fraudType,
        address indexed challenger
    );

    // =========================================================================
    // Lifecycle & State-Transition Entry Points
    // =========================================================================

    function registerDevice(
        uint8 alg,
        uint8 log2Window,
        bool rehashSha256,
        bytes calldata pkEncoded,
        bytes32 salt,
        address admin
    ) external returns (bytes32 deviceId);

    function anchorEpoch(
        EpochAttestation calldata att,
        bytes32 prevStateHead,
        bytes calldata sig,
        bytes calldata daAux
    ) external;

    function anchorEpochBatch(
        EpochAttestation[] calldata atts,
        bytes32 initialPrevHead,
        bytes[] calldata sigs,
        bytes[] calldata daAuxs
    ) external;

    function challengeEquivocation(
        EpochAttestation calldata attA,
        bytes calldata sigA,
        EpochAttestation calldata attB,
        bytes calldata sigB
    ) external;

    /// @notice Convicts a signer that commits an inconsistent bitmask popcount or leaf tag.
    /// @param bitmask  Packed MSB-first bitmask preimage (ceil(N/8) bytes) matching att.bitmaskHash.
    /// @param slotIdx  Target slot index j in [0, N) (ignored when leafData.length == 0).
    /// @param leafData Empty for popcount-only fraud; 48 bytes (bytes16 salt || bytes32 sampleHash)
    ///                 for a 0x00 telemetry opening contradicting B_e[j]==0; or 1 byte (uint8 reasonCode)
    ///                 for a 0x02 gap sentinel opening contradicting B_e[j]==1.
    /// @param proof    Positional Merkle sibling path of length d = log2(N) (empty if popcount-only).
    function challengeBitmaskFraud(
        EpochAttestation calldata att,
        bytes calldata sig,
        bytes calldata bitmask,
        uint16 slotIdx,
        bytes calldata leafData,
        bytes32[] calldata proof
    ) external;

    function rotateDeviceKey(
        bytes32 oldDeviceId,
        uint8 newAlg,
        bool newRehashSha256,
        bytes calldata newPkEncoded,
        bytes32 newSalt,
        bytes calldata dualAuthSig
    ) external returns (bytes32 newDeviceId);

    function revokeDevice(
        bytes32 deviceId,
        uint8 reasonCode,
        bytes calldata selfSig
    ) external;

    // =========================================================================
    // O(1) State & O(log N) Merkle Audit View Verifiers
    // =========================================================================

    function getDeviceState(bytes32 deviceId) external view returns (PackedState memory state);

    function predecessorOf(bytes32 deviceId) external view returns (bytes32);

    function domainSeparator() external view returns (bytes32);

    function verifySampleInclusion(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        bytes16 salt,
        bytes32 sampleHash,
        bytes32[] calldata proof
    ) external pure returns (bool);

    function verifyGapSentinel(
        bytes32 merkleRoot,
        uint64 epoch,
        uint16 slotIdx,
        uint8 reasonCode,
        bytes32[] calldata proof
    ) external pure returns (bool);
}
