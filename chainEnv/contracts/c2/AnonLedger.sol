// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./RoundBoard.sol";
import "./PoseidonT4.sol";
import "./PoseidonTree.sol";

interface IJoinVerifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[5] calldata) external view returns (bool);
}
interface IUploadVerifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[11] calldata) external view returns (bool);
}
interface IUpdateVerifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[13] calldata) external view returns (bool);
}
interface IClaimVerifier {
    function verifyProof(uint256[2] calldata, uint256[2][2] calldata, uint256[2] calldata, uint256[9] calldata) external view returns (bool);
}

/*
 * C2 (hardened): anonymous reputation and rewards. Replaces ReputationLedger + link escrow.
 *
 * Nobody (server, committee, chain reader) holds the pseudonym -> account link. A client's
 * reputation exists on chain only as a hiding commitment, a leaf of the state tree, and every
 * change to it comes with a Groth16 proof (zk/circuits) checked here:
 *
 *   register  stake + identity commitment idc; the contract builds the member leaf
 *             P(2, idc, regRound) itself, so regRound (probation) is the true round
 *   join      first state with rep = initRep                                   (join proof)
 *   uploads   the server relays each upload with its proof: current-epoch state, round nullifier,
 *             tier (0 = screened only: rep < tauAgg or on probation; 1..3 = aggregated, by weight);
 *             one upload per nullifier per round (upload proof)
 *   verdicts  per round, the committee's verdict-tree root; final when `threshold` members
 *             (a majority) post the same root -- the server cannot post or change verdicts
 *   update    after an epoch is final: next state with every verdict of the epoch applied
 *             (a rejection cannot be skipped); exit: same, and the stake is returned if the
 *             resulting rep >= exitTau, otherwise it goes to the reward pool  (update proof)
 *   rewards   pool per epoch; claims for epoch e are accepted during epochs
 *             [e + V, e + V + claimWindow) (vesting: rep >= rewardTau through e+1 .. e+V) and
 *             weighted tierWeight[tier] * work; payouts after the window, pull-based and O(1)
 *             per claim; unpaid remainder rolls over to a later pool       (claim proof)
 *
 * Rounds are numbered from 0; round r belongs to epoch r / E. The server opens/closes rounds
 * (time advances only through closeRound). Reputation is an integer in [0, 10^6].
 */
contract AnonLedger is RoundBoard {
    using PoseidonTree for PoseidonTree.Tree;

    // BN254 scalar field (public inputs and hashes live here)
    uint256 public constant P = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 public constant SCALE = 1000000;
    // compile-time parameters of the circuits (zk/circuits/*.circom main components)
    uint256 public constant E = 5;          // rounds per epoch
    uint256 public constant V = 3;          // vesting epochs
    uint256 public constant MEMBER_DEPTH = 10;
    uint256 public constant STATE_DEPTH = 16;

    struct Params {
        uint256 stake;           // wei per account
        uint256 initRep;         // reputation of a new account
        uint256 tauAgg;          // minimum reputation to be aggregated (C3); below it: tier 0
        uint256 probation;       // rounds a late account is screened but not aggregated (tier 0)
        uint256 thr1;            // upload tiers: [rep >= tauAgg] + [rep >= thr1] + [rep >= thr2]
        uint256 thr2;
        uint256 rewardTau;       // minimum reputation through the vesting period
        uint256 rt1;             // reward tiers
        uint256 rt2;
        uint256 exitTau;         // minimum reputation to get the stake back
        uint256 claimWindow;     // epochs during which claims are accepted
        uint256 withdrawWindow;  // epochs during which payouts can be taken
    }
    Params public params;
    uint256[3] public tierWeight;           // reward weight of tiers 1, 2, 3

    IJoinVerifier public immutable joinVerifier;
    IUploadVerifier public immutable uploadVerifier;
    IUpdateVerifier public immutable updateVerifier;
    IClaimVerifier public immutable claimVerifier;

    PoseidonTree.Tree internal members;
    PoseidonTree.Tree internal states;
    mapping(uint256 => bool) public registered;          // idc
    uint256 public stakesHeld;

    uint256 public currentRound;                          // the open round
    mapping(uint256 => bool) public joinNullifierUsed;
    mapping(uint256 => bool) public stateNullifierUsed;
    mapping(uint256 => bool) public claimNullifierUsed;

    mapping(uint256 => mapping(uint256 => bytes32)) public uploadHash;    // round => nullifier => hash
    mapping(uint256 => uint256) public uploadCount;

    // Step 0 (share complaints). Every member checks, before the round closes, that the tag/rho
    // share each upload's client sent it opens that client's commitment for this member (bound
    // in the upload proof's round-key hash). It posts one check per round, naming the uploads
    // whose share was missing or wrong; the client may answer by publishing that one share (one
    // of n additive shares: the tag stays hidden). The opening is a Poseidon hash, checked off
    // chain by every reader, as the beacon's group checks are. A complained slot with no valid
    // answer before the round closes is the client's fault: it is dropped, and no member is
    // blamed for it. closeRound waits until every member has checked (or shareWindow after the
    // last upload, if one is down) and until shareWindow after the last complaint, so a server
    // cannot close a round before a member can complain or a client can answer.
    uint256 public immutable shareWindow;                                 // seconds
    mapping(uint256 => uint256) public lastUploadAt;
    mapping(uint256 => uint256) public lastComplaintAt;
    mapping(uint256 => uint256) public shareCheckCount;
    mapping(uint256 => mapping(address => bool)) public shareChecked;
    mapping(uint256 => mapping(uint256 => mapping(address => bool))) public shareComplaint;  // round => nullifier => member

    mapping(uint256 => uint256) public verdictRoot;
    mapping(uint256 => bool) public verdictFinal;
    mapping(uint256 => mapping(uint256 => uint256)) public rootVotes;    // round => root => votes
    mapping(uint256 => mapping(address => bool)) public votedVerdict;

    struct ClaimRec {
        address recipient;
        uint256 weight;
        bool withdrawn;
    }
    mapping(uint256 => uint256) public pool;              // epoch => wei
    mapping(uint256 => uint256) public totalWeight;
    mapping(uint256 => uint256) public paid;
    mapping(uint256 => bool) public rolledOver;
    mapping(uint256 => mapping(uint256 => ClaimRec)) public claims;      // epoch => claim nullifier

    struct Upload {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256 stateRoot;
        uint256 nullifier;
        bytes32 uploadHash;       // commitment to the masked upload and the round's keys (C1)
        uint256 linkCommit;       // commitment to the collusion tag shared into the MPC (C3)
        uint256 tier;
    }

    event Registered(uint256 indexed idc, uint256 regRound, uint256 memberIndex, uint256 leaf);
    event Joined(uint256 indexed epoch, uint256 newState, uint256 stateIndex);
    event UploadRecorded(uint256 indexed round, uint256 nullifier, bytes32 uploadHash, uint256 linkCommit, uint256 tier);
    event RoundClosed(uint256 indexed round, uint256 uploads);
    event ShareChecked(uint256 indexed round, address indexed member, uint256 complaints);
    event ShareComplaint(uint256 indexed round, address indexed member, uint256 nullifier);
    // data: tag share, rho share, salt (32 bytes each), then the round's signing and box public
    // keys and the client's n share commitments, as round_key_hash binds them
    event ShareAnswer(uint256 indexed round, address indexed member, uint256 nullifier, bytes data);
    // verdicts: one byte per upload of the round, in UploadRecorded order (1 accepted, 2 rejected),
    // so every client can rebuild the tree and open its own leaf (and check it gives `root`)
    event VerdictVote(uint256 indexed round, address indexed member, uint256 root, uint256 votes, bytes verdicts);
    event VerdictFinal(uint256 indexed round, uint256 root);
    event Updated(uint256 indexed epoch, uint256 newState, uint256 stateIndex);
    event Exited(uint256 indexed epoch, bool refunded, address recipient, uint256 amount);
    event Funded(uint256 indexed epoch, uint256 amount);
    event Claimed(uint256 indexed epoch, uint256 claimNullifier, uint256 tier, uint256 work, uint256 weight, address recipient);
    event Withdrawn(uint256 indexed epoch, uint256 claimNullifier, address recipient, uint256 amount);
    event RolledOver(uint256 indexed fromEpoch, uint256 indexed toEpoch, uint256 amount);

    constructor(
        address[] memory _committee,
        uint256 _threshold,
        Params memory _params,
        uint256[3] memory _tierWeight,
        address[4] memory verifiers,     // join, upload, update, claim
        uint256 _shareWindow,
        uint256[2] memory _stake         // member stake, offline fee (Step 1)
    ) RoundBoard(_committee, _threshold, _stake[0], _stake[1]) {
        require(_params.initRep <= SCALE && _params.tauAgg <= SCALE && _params.thr1 <= SCALE && _params.thr2 <= SCALE
                && _params.rewardTau <= SCALE && _params.rt1 <= SCALE && _params.rt2 <= SCALE && _params.exitTau <= SCALE,
                "threshold above 1.0");
        require(_params.tauAgg <= _params.thr1 && _params.thr1 <= _params.thr2 && _params.rt1 <= _params.rt2,
                "tier thresholds out of order");
        require(_params.claimWindow > 0 && _params.withdrawWindow > 0, "empty window");
        require(_params.probation < 2 ** 31, "probation too long");
        params = _params;
        tierWeight = _tierWeight;
        shareWindow = _shareWindow;
        joinVerifier = IJoinVerifier(verifiers[0]);
        uploadVerifier = IUploadVerifier(verifiers[1]);
        updateVerifier = IUpdateVerifier(verifiers[2]);
        claimVerifier = IClaimVerifier(verifiers[3]);
        members.init(MEMBER_DEPTH);
        states.init(STATE_DEPTH);
    }

    // ------------------------------------------------------------------ views
    function currentEpoch() public view returns (uint256) {
        return currentRound / E;
    }

    function memberRoot() external view returns (uint256) {
        return members.root;
    }

    function stateRoot() external view returns (uint256) {
        return states.root;
    }

    function isMemberRoot(uint256 r) external view returns (bool) {
        return members.isRoot[r];
    }

    function isStateRoot(uint256 r) external view returns (bool) {
        return states.isRoot[r];
    }

    function memberCount() external view returns (uint256) {
        return members.nextIndex;
    }

    function stateCount() external view returns (uint256) {
        return states.nextIndex;
    }

    function epochFinal(uint256 epoch) public view returns (bool) {
        for (uint256 j = 0; j < E; j++) {
            if (!verdictFinal[epoch * E + j]) return false;
        }
        return true;
    }

    function _field(address a) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(a))) % P;
    }

    function _field(bytes32 h) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(h))) % P;
    }

    // ------------------------------------------------------------------ accounts
    function register(uint256 idc) external payable {
        require(msg.value == params.stake, "wrong stake");
        require(idc != 0 && idc < P, "bad identity commitment");
        require(!registered[idc], "already registered");
        registered[idc] = true;
        stakesHeld += msg.value;
        uint256 leaf = PoseidonT4.hash([uint256(2), idc, currentRound]);
        uint256 index = members.insert(leaf);
        emit Registered(idc, currentRound, index, leaf);
    }

    function join(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
                  uint256 _memberRoot, uint256 joinNullifier, uint256 newState) external {
        require(members.isRoot[_memberRoot], "unknown member root");
        require(!joinNullifierUsed[joinNullifier], "already joined");
        uint256 epoch = currentEpoch();
        uint256[5] memory pub = [_memberRoot, epoch, params.initRep, joinNullifier, newState];
        require(joinVerifier.verifyProof(a, b, c, pub), "invalid join proof");
        joinNullifierUsed[joinNullifier] = true;
        uint256 index = states.insert(newState);
        emit Joined(epoch, newState, index);
    }

    // ------------------------------------------------------------------ rounds
    function submitUploads(uint256 round, Upload[] calldata ups) external onlyServer {
        require(round == currentRound, "not the open round");
        require(!roundClosed[round], "round closed");
        uint256 epoch = round / E;
        for (uint256 i = 0; i < ups.length; i++) {
            Upload calldata u = ups[i];
            require(states.isRoot[u.stateRoot], "unknown state root");
            require(uploadHash[round][u.nullifier] == bytes32(0), "nullifier used this round");
            require(u.uploadHash != bytes32(0), "empty upload hash");
            uint256[11] memory pub = [u.stateRoot, round, epoch, u.nullifier, _field(u.uploadHash), u.linkCommit,
                                      params.tauAgg, params.probation, params.thr1, params.thr2, u.tier];
            require(uploadVerifier.verifyProof(u.a, u.b, u.c, pub), "invalid upload proof");
            uploadHash[round][u.nullifier] = u.uploadHash;
            emit UploadRecorded(round, u.nullifier, u.uploadHash, u.linkCommit, u.tier);
        }
        uploadCount[round] += ups.length;
        if (ups.length > 0) lastUploadAt[round] = block.timestamp;
    }

    /// A member's share check for the open round: the uploads whose share it did not get, or
    /// whose share does not open its commitment. Once per member per round.
    function postShareCheck(uint256 round, uint256[] calldata badNullifiers) external onlyMember {
        require(round == currentRound && !roundClosed[round], "not the open round");
        require(!shareChecked[round][msg.sender], "already checked");
        shareChecked[round][msg.sender] = true;
        shareCheckCount[round] += 1;
        for (uint256 i = 0; i < badNullifiers.length; i++) {
            uint256 nul = badNullifiers[i];
            require(uploadHash[round][nul] != bytes32(0), "no such upload");
            require(!shareComplaint[round][nul][msg.sender], "duplicate complaint");
            shareComplaint[round][nul][msg.sender] = true;
            emit ShareComplaint(round, msg.sender, nul);
        }
        if (badNullifiers.length > 0) lastComplaintAt[round] = block.timestamp;
        emit ShareChecked(round, msg.sender, badNullifiers.length);
    }

    /// The answer to a complaint: the share, opened in public. Sent by anyone (the client goes
    /// through a relayer); readers keep the answers whose opening checks.
    function answerShareComplaint(uint256 round, uint256 nullifier, address member, bytes calldata data) external {
        require(!roundClosed[round], "round closed");
        require(shareComplaint[round][nullifier][member], "no such complaint");
        require(data.length >= 160, "short answer");
        emit ShareAnswer(round, member, nullifier, data);
    }

    /// Earliest block time at which closeRound(round) may be called.
    function closeAllowedAt(uint256 round) public view returns (uint256 t) {
        if (shareCheckCount[round] < committee.length && lastUploadAt[round] != 0) t = lastUploadAt[round] + shareWindow;
        if (lastComplaintAt[round] != 0 && lastComplaintAt[round] + shareWindow > t) t = lastComplaintAt[round] + shareWindow;
    }

    /// Fixes the round's uploads (C1 commit-first) and opens the next round.
    function closeRound(uint256 round) external onlyServer {
        require(round == currentRound, "not the open round");
        require(block.timestamp >= closeAllowedAt(round), "share window open");
        _closeRound(round);
        currentRound = round + 1;
        emit RoundClosed(round, uploadCount[round]);
    }

    /// A committee member's verdict-tree root for a closed round (built from the round's
    /// UploadRecorded events and the MPC's verdicts), with the verdict list it was built from.
    /// Final once `threshold` members post the same root. (The list is not checked here -- a
    /// Poseidon tree of 128 leaves is too costly on chain; clients rebuild the tree from it and
    /// use a list that gives the final root, which every honest member's list does.)
    function postVerdictRoot(uint256 round, uint256 root, bytes calldata verdicts) external onlyMember {
        require(roundClosed[round], "round open");
        require(!verdictFinal[round], "verdicts final");
        require(!votedVerdict[round][msg.sender], "already voted");
        require(root != 0 && root < P, "bad root");
        // an empty list voids the round (e.g. it was stopped by honest parties): every upload is
        // absent from the tree, so no reputation changes
        require(verdicts.length == uploadCount[round] || verdicts.length == 0, "one verdict per upload");
        for (uint256 i = 0; i < verdicts.length; i++) {
            require(verdicts[i] == 0x01 || verdicts[i] == 0x02, "verdict must be 1 or 2");
        }
        votedVerdict[round][msg.sender] = true;
        uint256 votes = ++rootVotes[round][root];
        emit VerdictVote(round, msg.sender, root, votes, verdicts);
        if (votes >= threshold) {
            verdictFinal[round] = true;
            verdictRoot[round] = root;
            emit VerdictFinal(round, root);
        }
    }

    // ------------------------------------------------------------------ epoch update / exit
    function _updatePub(uint256 _stateRoot, uint256 epoch, uint256 stateNullifier, uint256 newState,
                        uint256 isExit, uint256 exitOk, uint256 signal) internal view returns (uint256[13] memory pub) {
        require(epochFinal(epoch), "epoch not final");
        require(states.isRoot[_stateRoot], "unknown state root");
        require(!stateNullifierUsed[stateNullifier], "state already spent");
        pub[0] = _stateRoot;
        pub[1] = epoch;
        for (uint256 j = 0; j < E; j++) pub[2 + j] = verdictRoot[epoch * E + j];
        pub[7] = stateNullifier;
        pub[8] = newState;
        pub[9] = isExit;
        pub[10] = params.exitTau;
        pub[11] = exitOk;
        pub[12] = signal;
    }

    function update(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
                    uint256 _stateRoot, uint256 epoch, uint256 stateNullifier, uint256 newState) external {
        uint256[13] memory pub = _updatePub(_stateRoot, epoch, stateNullifier, newState, 0, 0, 0);
        require(updateVerifier.verifyProof(a, b, c, pub), "invalid update proof");
        stateNullifierUsed[stateNullifier] = true;
        uint256 index = states.insert(newState);
        emit Updated(epoch + 1, newState, index);
    }

    /// Leave after epoch `epoch`: its verdicts are applied in the proof, the state is spent (no
    /// later state can exist), and the stake goes to `recipient` if rep >= exitTau, else to the
    /// reward pool.
    function exit(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
                  uint256 _stateRoot, uint256 epoch, uint256 stateNullifier, uint256 newState,
                  uint256 exitOk, address payable recipient) external {
        require(exitOk <= 1, "bad exitOk");
        require(recipient != address(0), "no recipient");
        uint256[13] memory pub = _updatePub(_stateRoot, epoch, stateNullifier, newState, 1, exitOk, _field(recipient));
        require(updateVerifier.verifyProof(a, b, c, pub), "invalid exit proof");
        stateNullifierUsed[stateNullifier] = true;
        uint256 amount = params.stake;
        stakesHeld -= amount;
        if (exitOk == 1) {
            emit Exited(epoch, true, recipient, amount);
            (bool ok, ) = recipient.call{value: amount}("");
            require(ok, "refund failed");
        } else {
            pool[currentEpoch()] += amount;
            emit Exited(epoch, false, recipient, 0);
            emit Funded(currentEpoch(), amount);
        }
    }

    // ------------------------------------------------------------------ rewards
    function fund(uint256 epoch) external payable {
        require(msg.value > 0, "nothing sent");
        require(epoch + V + params.claimWindow > currentEpoch(), "claim window of that epoch is over");
        pool[epoch] += msg.value;
        emit Funded(epoch, msg.value);
    }

    function claim(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c,
                   uint256 _stateRoot, uint256 epoch, uint256 claimNullifier, uint256 tier, uint256 work,
                   address recipient) external {
        uint256 now_ = currentEpoch();
        require(now_ >= epoch + V, "still vesting");
        require(now_ < epoch + V + params.claimWindow, "claim window closed");
        require(states.isRoot[_stateRoot], "unknown state root");
        require(!claimNullifierUsed[claimNullifier], "already claimed");
        require(tier >= 1 && tier <= 3, "bad tier");
        require(work >= 1 && work <= E, "bad work");
        require(recipient != address(0), "no recipient");
        uint256[9] memory pub = [_stateRoot, epoch, claimNullifier, params.rewardTau, params.rt1, params.rt2,
                                 tier, work, _field(recipient)];
        require(claimVerifier.verifyProof(a, b, c, pub), "invalid claim proof");
        claimNullifierUsed[claimNullifier] = true;
        uint256 weight = tierWeight[tier - 1] * work;
        claims[epoch][claimNullifier] = ClaimRec(recipient, weight, false);
        totalWeight[epoch] += weight;
        emit Claimed(epoch, claimNullifier, tier, work, weight, recipient);
    }

    /// Pays a claim to its bound recipient (anyone may call: a fresh payout address has no gas).
    function withdraw(uint256 epoch, uint256 claimNullifier) external {
        uint256 now_ = currentEpoch();
        uint256 open = epoch + V + params.claimWindow;
        require(now_ >= open, "claim window still open");
        require(now_ < open + params.withdrawWindow, "withdraw window closed");
        ClaimRec storage r = claims[epoch][claimNullifier];
        require(r.weight > 0, "no such claim");
        require(!r.withdrawn, "already withdrawn");
        r.withdrawn = true;
        uint256 amount = (pool[epoch] * r.weight) / totalWeight[epoch];
        paid[epoch] += amount;
        emit Withdrawn(epoch, claimNullifier, r.recipient, amount);
        (bool ok, ) = payable(r.recipient).call{value: amount}("");
        require(ok, "transfer failed");
    }

    /// After the withdraw window, what was not paid (no claims, unwithdrawn claims, rounding)
    /// moves to the current epoch's pool.
    function rollover(uint256 epoch) external {
        uint256 now_ = currentEpoch();
        require(now_ >= epoch + V + params.claimWindow + params.withdrawWindow, "withdraw window still open");
        require(!rolledOver[epoch], "already rolled over");
        rolledOver[epoch] = true;
        uint256 rest = pool[epoch] - paid[epoch];
        pool[now_] += rest;
        emit RolledOver(epoch, now_, rest);
    }
}
