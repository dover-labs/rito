// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import "../RitoDisputeGate.sol";

/// @notice Zero-dependency Foundry test suite for RitoDisputeGate.
contract RitoDisputeGateTest {
    function testOpenAndChallengeWithinWindow() public {
        RitoDisputeGate g = new RitoDisputeGate();
        bytes32 id = keccak256("case-1");
        g.openCase(id, keccak256("proc"), keccak256("out"), 60_000);
        g.submitChallenge(id, keccak256("evidence"));

        (bool okDup,) = address(g).call(abi.encodeWithSelector(RitoDisputeGate.submitChallenge.selector, id, keccak256("evidence2")));
        require(!okDup, "duplicate challenge must revert");
    }

    function testRejectsEarlyFinalizeAndUnfinalizedConsequence() public {
        RitoDisputeGate g = new RitoDisputeGate();
        bytes32 id = keccak256("case-2");
        g.openCase(id, keccak256("proc"), keccak256("out"), 60_000);

        (bool okEarly,) = address(g).call(abi.encodeWithSelector(RitoDisputeGate.finalizeCase.selector, id));
        require(!okEarly, "early finalize must revert");

        (bool okConseq,) = address(g).call(abi.encodeWithSelector(RitoDisputeGate.consumeConsequence.selector, id, keccak256("c1")));
        require(!okConseq, "unfinalized consequence must revert");
    }
}
