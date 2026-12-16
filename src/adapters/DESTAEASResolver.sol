// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.31;

import {IDESTA} from "../interfaces/IDESTA.sol";

/// @notice Canonical Ethereum Attestation Service (EAS) Attestation record layout.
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

/// @title DESTAEASResolver — Lineage-Safe Stateful EAS Schema Resolver for DESTA
/// @notice Bridges `IDESTA` O(1) hardware telemetry commitments to Ethereum Attestation Service schemas.
contract DESTAEASResolver {
    struct Checkpoint {
        uint40 epoch;       // Last settled epoch index for this lineage root
        uint48 gaps;        // Cumulative gaps at `epoch`
        uint40 excursions;  // Cumulative SLA excursions at `epoch`
        uint32 failedCount; // Number of non-compliant windows settled via `settleFailedWindow`
    }

    uint32 internal constant FLAG_ACTIVE  = 0x02;
    uint32 internal constant FLAG_ROTATED = 0x04;
    uint32 internal constant FLAG_SLASHED = 0x08;

    IDESTA  public immutable desta;
    address public immutable eas;
    uint256 public immutable minAvailBps;
    uint40  public immutable maxWindowExcursions;
    uint64  public immutable minWindowEpochs;
    uint64  public immutable maxWindowEpochs;
    address public immutable authorizedAttester;

    mapping(bytes32 => Checkpoint) public lastCkpt;

    error OnlyEAS();
    error InvalidConfig();
    error NotPayable();
    error DeviceNotActive(bytes32 deviceId);
    error NoPendingEpochs(bytes32 rootId, uint40 currentEpoch);
    error WindowCompliant(bytes32 rootId, uint40 fromEpoch, uint40 toEpoch);

    event SLACheckpointMinted(
        bytes32 indexed rootId,
        bytes32 indexed deviceId,
        uint40 fromEpoch,
        uint40 toEpoch,
        uint48 windowGaps,
        uint40 windowExcursions
    );

    event SLAWindowFailed(
        bytes32 indexed rootId,
        bytes32 indexed deviceId,
        uint40 fromEpoch,
        uint40 toEpoch,
        uint48 windowGaps,
        uint40 windowExcursions
    );

    constructor(
        IDESTA _desta,
        address _eas,
        uint256 _minAvailBps,
        uint40 _maxWindowExcursions,
        uint64 _minWindowEpochs,
        uint64 _maxWindowEpochs,
        address _authorizedAttester
    ) {
        if (
            address(_desta) == address(0) ||
            _eas == address(0) ||
            _minAvailBps > 10_000 ||
            _minWindowEpochs == 0 ||
            (_maxWindowEpochs != 0 && _minWindowEpochs > _maxWindowEpochs)
        ) {
            revert InvalidConfig();
        }
        desta               = _desta;
        eas                 = _eas;
        minAvailBps         = _minAvailBps;
        maxWindowExcursions = _maxWindowExcursions;
        minWindowEpochs     = _minWindowEpochs;
        maxWindowEpochs     = _maxWindowEpochs;
        authorizedAttester  = _authorizedAttester;
    }

    function isPayable() external pure returns (bool) {
        return false;
    }

    function attest(Attestation calldata a) external payable returns (bool) {
        if (msg.value != 0) revert NotPayable();
        return onAttest(a, 0);
    }

    function revoke(Attestation calldata a) external payable returns (bool) {
        if (msg.value != 0) revert NotPayable();
        return onRevoke(a, 0);
    }

    function onAttest(Attestation calldata a, uint256 /*value*/) public returns (bool) {
        if (msg.sender != eas) revert OnlyEAS();
        if (a.data.length < 33) return false;

        uint8 mode = uint8(a.data[0]);

        if (mode == 0x01) {
            (
                IDESTA.EpochAttestation memory att,
                bytes32 prevHead,
                bytes memory sig,
                bytes memory daAux
            ) = abi.decode(a.data[1:], (IDESTA.EpochAttestation, bytes32, bytes, bytes));
            desta.anchorEpoch(att, prevHead, sig, daAux);
            return true;
        }

        if (mode == 0x02) {
            if (a.data.length != 33) return false;
            bytes32 devId = abi.decode(a.data[1:33], (bytes32));
            bytes32 rootId = desta.rootOf(devId);
            if (rootId == bytes32(0)) return false;

            address reqAttester = authorizedAttester == address(0)
                ? desta.adminOf(rootId)
                : authorizedAttester;
            if (reqAttester == address(0) || a.attester != reqAttester) return false;

            IDESTA.PackedState memory s = desta.getDeviceState(devId);
            if ((s.cfg & (FLAG_ROTATED | FLAG_SLASHED)) != 0) return false;

            Checkpoint memory cp = lastCkpt[rootId];
            if (s.epoch <= cp.epoch) return false;

            uint64 dEpochs = uint64(s.epoch - cp.epoch);
            bool isActive = (s.cfg & FLAG_ACTIVE) != 0;
            if (isActive && dEpochs < minWindowEpochs) return false;

            if (s.cumulativeGaps < cp.gaps || s.cumulativeExcursions < cp.excursions) return false;
            uint48 dGap   = s.cumulativeGaps - cp.gaps;
            uint40 dExcur = s.cumulativeExcursions - cp.excursions;

            if (maxWindowEpochs != 0 && dEpochs > maxWindowEpochs && (dGap != 0 || dExcur != 0)) {
                return false;
            }

            uint256 win   = uint256(1) << ((s.cfg >> 8) & 0x1F);
            uint256 total = uint256(dEpochs) * win;
            if (uint256(dGap) > total) return false;
            if ((total - uint256(dGap)) * 10_000 < total * minAvailBps) return false;
            if (dExcur > maxWindowExcursions) return false;

            lastCkpt[rootId] = Checkpoint({
                epoch:       s.epoch,
                gaps:        s.cumulativeGaps,
                excursions:  s.cumulativeExcursions,
                failedCount: cp.failedCount
            });

            emit SLACheckpointMinted(rootId, devId, cp.epoch, s.epoch, dGap, dExcur);
            return true;
        }

        return false;
    }

    function onRevoke(Attestation calldata a, uint256 /*value*/) public view returns (bool) {
        if (msg.sender != eas) revert OnlyEAS();
        if (a.data.length < 33) return false;
        bytes32 devId = abi.decode(a.data[1:33], (bytes32));
        return desta.isLineageSlashed(devId);
    }

    function settleFailedWindow(bytes32 devId)
        external
        returns (uint40 fromEpoch, uint40 toEpoch)
    {
        bytes32 rootId = desta.rootOf(devId);
        IDESTA.PackedState memory s = desta.getDeviceState(devId);
        if (rootId == bytes32(0) || (s.cfg & (FLAG_ROTATED | FLAG_SLASHED)) != 0) {
            revert DeviceNotActive(devId);
        }

        Checkpoint memory cp = lastCkpt[rootId];
        if (s.epoch <= cp.epoch) revert NoPendingEpochs(rootId, s.epoch);

        uint64 dEpochs = uint64(s.epoch - cp.epoch);
        bool isActive  = (s.cfg & FLAG_ACTIVE) != 0;
        uint48 dGap    = s.cumulativeGaps - cp.gaps;
        uint40 dExcur  = s.cumulativeExcursions - cp.excursions;
        uint256 win    = uint256(1) << ((s.cfg >> 8) & 0x1F);
        uint256 total  = uint256(dEpochs) * win;

        bool availBreach  = (!isActive || dEpochs >= minWindowEpochs)
            && (uint256(dGap) > total || (total - uint256(dGap)) * 10_000 < total * minAvailBps);
        bool excurBreach  = dExcur > maxWindowExcursions;
        bool windowBreach = maxWindowEpochs != 0 && dEpochs > maxWindowEpochs && (dGap != 0 || dExcur != 0);

        if (!availBreach && !excurBreach && !windowBreach) {
            revert WindowCompliant(rootId, cp.epoch, s.epoch);
        }

        fromEpoch = cp.epoch;
        toEpoch   = s.epoch;

        lastCkpt[rootId] = Checkpoint({
            epoch:       s.epoch,
            gaps:        s.cumulativeGaps,
            excursions:  s.cumulativeExcursions,
            failedCount: cp.failedCount + 1
        });

        emit SLAWindowFailed(rootId, devId, fromEpoch, toEpoch, dGap, dExcur);
    }
}
