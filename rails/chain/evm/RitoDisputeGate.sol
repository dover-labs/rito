// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title RitoDisputeGate
/// @notice Bounded dispute window and single-use consequence gate matching Rito core-v1 invariants.
contract RitoDisputeGate {
    error CaseExists(bytes32 caseId);
    error CaseNotFound(bytes32 caseId);
    error BadWindow();
    error WindowClosed();
    error WindowStillOpen();
    error CaseAlreadyChallenged();
    error CaseNotFinalized();
    error ConsequenceAlreadyConsumed(bytes32 consequenceId);

    struct CaseRecord {
        bytes32 procedureRoot;
        bytes32 outcomeDigest;
        uint64 openTimeMs;
        uint64 closeTimeMs;
        bool challenged;
        bool finalized;
    }

    mapping(bytes32 => CaseRecord) public cases;
    mapping(bytes32 => mapping(bytes32 => bool)) public consumedConsequences;

    event CaseOpened(bytes32 indexed caseId, bytes32 procedureRoot, bytes32 outcomeDigest, uint64 openTimeMs, uint64 closeTimeMs);
    event CaseChallenged(bytes32 indexed caseId, bytes32 challengeDigest, address indexed challenger, uint64 timestampMs);
    event CaseFinalized(bytes32 indexed caseId, bytes32 outcomeDigest, uint64 finalizedMs);
    event ConsequenceConsumed(bytes32 indexed caseId, bytes32 indexed consequenceId, address indexed consumer);

    function openCase(
        bytes32 caseId,
        bytes32 procedureRoot,
        bytes32 outcomeDigest,
        uint64 windowDurationMs
    ) external {
        if (cases[caseId].openTimeMs != 0) revert CaseExists(caseId);
        if (windowDurationMs == 0) revert BadWindow();
        uint64 nowMs = uint64(block.timestamp) * 1000;
        uint64 closeMs = nowMs + windowDurationMs;
        cases[caseId] = CaseRecord({
            procedureRoot: procedureRoot,
            outcomeDigest: outcomeDigest,
            openTimeMs: nowMs,
            closeTimeMs: closeMs,
            challenged: false,
            finalized: false
        });
        emit CaseOpened(caseId, procedureRoot, outcomeDigest, nowMs, closeMs);
    }

    function submitChallenge(bytes32 caseId, bytes32 challengeDigest) external {
        CaseRecord storage c = cases[caseId];
        if (c.openTimeMs == 0) revert CaseNotFound(caseId);
        uint64 nowMs = uint64(block.timestamp) * 1000;
        if (nowMs > c.closeTimeMs) revert WindowClosed();
        if (c.challenged) revert CaseAlreadyChallenged();
        c.challenged = true;
        emit CaseChallenged(caseId, challengeDigest, msg.sender, nowMs);
    }

    function finalizeCase(bytes32 caseId) external {
        CaseRecord storage c = cases[caseId];
        if (c.openTimeMs == 0) revert CaseNotFound(caseId);
        if (c.challenged) revert CaseAlreadyChallenged();
        uint64 nowMs = uint64(block.timestamp) * 1000;
        if (nowMs <= c.closeTimeMs) revert WindowStillOpen();
        c.finalized = true;
        emit CaseFinalized(caseId, c.outcomeDigest, nowMs);
    }

    function consumeConsequence(bytes32 caseId, bytes32 consequenceId) external {
        CaseRecord storage c = cases[caseId];
        if (!c.finalized) revert CaseNotFinalized();
        if (consumedConsequences[caseId][consequenceId]) revert ConsequenceAlreadyConsumed(consequenceId);
        consumedConsequences[caseId][consequenceId] = true;
        emit ConsequenceConsumed(caseId, consequenceId, msg.sender);
    }
}
