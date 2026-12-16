// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

/// @title IDESTASlashHook — Optional Collateral-Slashing Callback Interface
/// @notice Implemented by bonded staking or SLA vault contracts acting as a device `admin`.
interface IDESTASlashHook {
    /// @notice Invoked (gas-capped, non-blocking) when a device lineage is convicted of fraud.
    /// @param rootId Canonical genesis device identifier for the lineage.
    /// @param deviceId Specific device record against which fraud was proven.
    /// @param epoch Epoch index of the fraudulent attestation.
    /// @param fraudType 0x01 = split-view equivocation, 0x02 = popcount/padding mismatch, 0x03 = leaf-tag contradiction.
    /// @param challenger Address that submitted the valid fraud proof.
    function onDeviceSlashed(
        bytes32 rootId,
        bytes32 deviceId,
        uint64 epoch,
        uint8 fraudType,
        address challenger
    ) external;
}

/// @title IDESTA — Deterministic Edge-State and Hardware Telemetry Attestations
/// @notice Curve-agile, O(1)-storage, gap- and excursion-evident hardware telemetry commitment interface.
interface IDESTA {
    // =========================================================================
    // Canonical Structs
    // =========================================================================

    struct EpochAttestation {
        bytes32 deviceId;       // Domain-separated device identifier
        uint64  epoch;          // Strictly monotonic epoch index (e = e_prev + 1)
        bytes32 stateHead;      // Rolling chain head h_e (recomputed onchain from h_prev)
        bytes32 merkleRoot;     // Positional salted Merkle root R_e (tags 0x00/0x01/0x02)
        bytes32 bitmaskHash;    // Keccak256(B_e) over packed MSB-first presence bitmask
        uint32  gapCount;       // g_e = N - popcount(B_e), bounded by 0 <= g_e <= N
        uint32  excursionCount; // x_e = hardware-attested SLA excursion count (0 <= x_e <= N - g_e)
        uint8   daMode;         // 0x00=None, 0x01=Calldata, 0x02=CIDv1, 0x03=EIP4844Blob
        bytes32 daCommitment;   // Payload digest, CIDv1 hash, or pre-bound versioned blob hash v_B
    }

    struct PackedState {
        bytes12 head96;               // [255..160] MSB_96(h_e) truncated rolling chain head
        uint40  epoch;                // [159..120] Latest anchored monotonic epoch counter
        uint48  cumulativeGaps;       // [119..72]  Cumulative unattested slots Gamma_e across [1..e]
        uint40  cumulativeExcursions; // [71..32]   Cumulative attested SLA excursions Xi_e across [1..e]
        uint32  cfg;                  // [31..0]    [0]=rehashSha256,[1]=active,[2]=rot,[3]=slashed,[8..12]=log2(N),[16..23]=alg,[24..31]=rotDepth
    }

    // =========================================================================
    // Custom Errors
    // =========================================================================

    error DeviceUnknown(bytes32 deviceId);
    error DeviceAlreadyRegistered(bytes32 deviceId);
    error KeyAlreadyRegistered(bytes32 keyHash);
    error DeviceInactive(bytes32 deviceId);
    error InvalidWindowExponent(uint8 log2Window);
    error InvalidSchemeOrKey(uint8 alg);
    error InvalidEpochSequence(uint64 expected, uint64 provided);
    error InvalidChainLink(bytes12 expectedHead96, bytes12 providedHead96);
    error InvalidStateHead(bytes32 expected, bytes32 provided);
    error InvalidGapCount(uint32 gapCount, uint32 windowSize);
    error InvalidExcursionCount(uint32 excursionCount, uint32 presentCount);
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
        uint32 excursionCount,
        uint8 daMode,
        bytes32 resolvedDaPtr
    );

    event BlobAttached(
        bytes32 indexed deviceId,
        uint64 indexed epoch,
        bytes32 indexed versionedHash,
        uint32 blobOffset
    );

    event RelayerUpdated(bytes32 indexed rootId, address indexed relayer);

    event SlashHookFailed(bytes32 indexed rootId, address indexed hook);

    event DeviceKeyRotated(
        bytes32 indexed rootId,
        bytes32 indexed oldId,
        bytes32 indexed newId,
        uint64 rotEpoch
    );

    event DeviceRevoked(
        bytes32 indexed deviceId,
        uint8 reasonCode,
        uint64 finalEpoch
    );

    event DeviceSlashed(
        bytes32 indexed rootId,
        bytes32 indexed deviceId,
        uint64 epoch,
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

    function setRelayer(bytes32 deviceId, address relayer) external;

    // =========================================================================
    // O(1) State, Lineage & O(log N) Merkle Audit View Verifiers
    // =========================================================================

    function getDeviceState(bytes32 deviceId) external view returns (PackedState memory state);

    function rootOf(bytes32 deviceId) external view returns (bytes32);

    function predecessorOf(bytes32 deviceId) external view returns (bytes32);

    function successorOf(bytes32 deviceId) external view returns (bytes32);

    function adminOf(bytes32 deviceId) external view returns (address);

    function relayerOf(bytes32 deviceId) external view returns (address);

    function isLineageSlashed(bytes32 deviceId) external view returns (bool);

    function slashedBy(bytes32 deviceId) external view returns (address);

    function isKeyRegistered(uint8 alg, bytes calldata pkEncoded) external view returns (bool);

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
