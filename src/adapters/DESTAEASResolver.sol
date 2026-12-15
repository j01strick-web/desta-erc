// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IDESTA} from "../interfaces/IDESTA.sol";

/// @title DESTAEASResolver — Stateful EAS Schema Resolver Bridge for IDESTA
/// @notice Bridges hardware-rooted O(1) DESTA state into Ethereum Attestation Service schemas.
contract DESTAEASResolver {
    // =========================================================================
    // Minimal EAS Attestation ABI Struct (Zero-Dependency)
    // =========================================================================

    struct Attestation {
        bytes32 uid;
        bytes32 schema;
        uint64  time;
        uint64  expirationTime;
        uint64  revocationTime;
        bytes32 refUID;
        address recipient;
        address attester;
        bool    revocable;
        bytes   data;
    }

    struct Checkpoint {
        uint64 epoch;
        uint64 gaps;
    }

    // =========================================================================
    // Constants, Immutables & Storage
    // =========================================================================

    uint8   public constant MODE_SYNC_ANCHOR = 0x01;
    uint8   public constant MODE_SLA_CKPT    = 0x02;
    uint32  internal constant FLAG_SLASHED   = 0x08;
    uint256 internal constant BPS_DENOM      = 10_000;
    uint256 internal constant MAX_ROT_HOPS   = 16;

    IDESTA  public immutable desta;
    address public immutable eas;
    uint256 public immutable minAvailBps; // e.g., 9900 = 99.00%

    /// @dev Packed 128-bit billing checkpoint per deviceId preventing window overlap or spoofing
    mapping(bytes32 deviceId => Checkpoint ckpt) public lastCkpt;

    // =========================================================================
    // Errors & Events
    // =========================================================================

    error OnlyEAS();
    error InvalidThreshold(uint256 minAvailBps);
    error ZeroAddress();

    event SLACheckpointMinted(
        bytes32 indexed deviceId,
        uint64 fromEpoch,
        uint64 toEpoch,
        uint64 deltaGaps,
        uint256 availBps
    );

    // =========================================================================
    // Constructor
    // =========================================================================

    constructor(IDESTA _desta, address _eas, uint256 _minAvailBps) {
        if (address(_desta) == address(0) || _eas == address(0)) revert ZeroAddress();
        if (_minAvailBps == 0 || _minAvailBps > BPS_DENOM) revert InvalidThreshold(_minAvailBps);
        desta = _desta;
        eas = _eas;
        minAvailBps = _minAvailBps;
    }

    // =========================================================================
    // EAS Resolver Hooks
    // =========================================================================

    function isPayable() external pure returns (bool) {
        return false;
    }

    function onAttest(
        Attestation calldata a,
        uint256 /* value */
    ) external returns (bool) {
        if (msg.sender != eas) revert OnlyEAS();
        if (a.data.length < 33) return false;

        uint8 mode = uint8(a.data[0]);

        if (mode == MODE_SYNC_ANCHOR) {
            (
                IDESTA.EpochAttestation memory att,
                bytes32 prevHead,
                bytes memory sig,
                bytes memory daAux
            ) = abi.decode(a.data[1:], (IDESTA.EpochAttestation, bytes32, bytes, bytes));

            desta.anchorEpoch(att, prevHead, sig, daAux);
            return true;
        }

        if (mode == MODE_SLA_CKPT) {
            bytes32 devId = abi.decode(a.data[1:33], (bytes32));
            IDESTA.PackedState memory s = desta.getDeviceState(devId);

            // Reject unknown or slashed devices (slashing propagates across rotations in DESTA)
            if (s.cfg == 0 || (s.cfg & FLAG_SLASHED) != 0) return false;

            // Inherit prior checkpoint across key-rotation lineage if not yet checkpointed under devId
            Checkpoint memory cp = _resolveCheckpoint(devId);
            if (s.epoch <= cp.epoch) return false;

            uint256 win = uint256(1) << ((s.cfg >> 8) & 0x1f);
            uint256 totalSlots = uint256(s.epoch - cp.epoch) * win;
            if (s.cumulativeGaps < cp.gaps) return false;

            uint256 deltaGaps = uint256(s.cumulativeGaps - cp.gaps);
            if (deltaGaps > totalSlots) return false;

            uint256 availBps = ((totalSlots - deltaGaps) * BPS_DENOM) / totalSlots;
            if (availBps < minAvailBps) return false;

            lastCkpt[devId] = Checkpoint({epoch: s.epoch, gaps: s.cumulativeGaps});
            emit SLACheckpointMinted(devId, cp.epoch, s.epoch, uint64(deltaGaps), availBps);
            return true;
        }

        return false;
    }

    function onRevoke(
        Attestation calldata a,
        uint256 /* value */
    ) external view returns (bool) {
        if (msg.sender != eas) revert OnlyEAS();
        if (a.data.length < 33) return false;

        // Because EpochAttestation is a static ABI tuple, a.data[1:33] encodes deviceId in both modes
        bytes32 devId = abi.decode(a.data[1:33], (bytes32));
        return (desta.getDeviceState(devId).cfg & FLAG_SLASHED) != 0;
    }

    // =========================================================================
    // Internal Helpers
    // =========================================================================

    function _resolveCheckpoint(bytes32 devId) internal view returns (Checkpoint memory cp) {
        cp = lastCkpt[devId];
        if (cp.epoch != 0) return cp;

        bytes32 cur = desta.predecessorOf(devId);
        for (uint256 hop = 0; hop < MAX_ROT_HOPS && cur != bytes32(0); ) {
            cp = lastCkpt[cur];
            if (cp.epoch != 0) return cp;
            cur = desta.predecessorOf(cur);
            unchecked {
                ++hop;
            }
        }
        return Checkpoint({epoch: 0, gaps: 0});
    }
}
