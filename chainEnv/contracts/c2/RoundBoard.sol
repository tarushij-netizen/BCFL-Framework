// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/*
 * The round bulletin board of hardened C1 (beacon deals, complaints, reveals, reconstruction
 * shares, anchors, outcome), as the C1 code expects it (carried over unchanged from the first C2
 * ledger). A contract that inherits it decides when a round closes (_closeRound).
 *
 * While a round is open, members post beacon deals, complaints and answers. Once it is closed
 * (the round's uploads are fixed), they post reveals and reconstruction shares, so the round's
 * sketch seed cannot exist while any upload can still change. Deal data travels in events, with
 * only its hash in storage; group checks (Ristretto255) are done off chain by every reader.
 *
 * Committee Step 1 (seats, stake, standby): every member and standby deposits a stake. A seat is
 * replaced only when `threshold` members vote for it, never by the server: reason 1 (a member
 * changed a share in the MPC; its share commitment on chain shows it) cuts the whole stake,
 * reason 2 (missed a deadline or crashed; no proof, it may be the network) cuts `offlineFee`.
 * The next standby (in the order they joined) takes the seat and committeeVersion goes up; the
 * agents re-read the committee when it does. A removed member or a standby that is not seated
 * can take back what is left of its stake.
 */
abstract contract RoundBoard {
    address public server;
    mapping(address => bool) public isMember;
    address[] public committee;
    uint256 public threshold;

    uint256 public immutable memberStake;
    uint256 public immutable offlineFee;
    uint256 public committeeVersion;
    uint256 public slashedTotal;                 // cut stakes, kept in the contract
    mapping(address => uint256) public stakeOf;
    mapping(address => bool) public isStandby;
    address[] public standby;                    // in join order; standby[standbyNext..] wait
    uint256 public standbyNext;
    // votes per (committee version, round, target, reason)
    mapping(bytes32 => uint256) public replaceVotes;
    mapping(bytes32 => mapping(address => bool)) public votedReplace;

    mapping(uint256 => bool) public roundClosed;
    mapping(uint256 => mapping(address => bytes32)) public dealHash;
    mapping(uint256 => mapping(address => bytes32)) public revealOf;
    // digest of the posts the server relayed, per round and phase (0 setup, 1 uploads,
    // 2 outcome, 3 final); write-once
    mapping(uint256 => mapping(uint8 => bytes32)) public anchorOf;

    event BeaconDeal(uint256 indexed round, address indexed dealer, bytes data);
    event BeaconComplaint(uint256 indexed round, address indexed member, address indexed dealer);
    event BeaconAnswer(uint256 indexed round, address indexed dealer, address indexed member, bytes32 share);
    event BeaconReveal(uint256 indexed round, address indexed dealer, bytes32 secret);
    event BeaconRecon(uint256 indexed round, address indexed member, address indexed dealer, bytes32 share);
    event RoundOutcome(uint256 indexed round, bool sumCheck);
    event Anchor(uint256 indexed round, uint8 phase, bytes32 digest);
    event StakeDeposited(address indexed who, uint256 amount);
    event StandbyJoined(address indexed who, uint256 position);
    event ReplaceVote(uint256 indexed round, address indexed voter, address indexed target, uint8 reason);
    event SeatChanged(uint256 version, uint256 seat, address oldMember, address newMember, uint8 reason,
                      uint256 round, uint256 cut);

    modifier onlyServer() {
        require(msg.sender == server, "only server");
        _;
    }
    modifier onlyMember() {
        require(isMember[msg.sender], "only committee");
        _;
    }

    constructor(address[] memory _committee, uint256 _threshold, uint256 _memberStake, uint256 _offlineFee) {
        require(_offlineFee <= _memberStake, "fee above stake");
        memberStake = _memberStake;
        offlineFee = _offlineFee;
        require(_threshold > 0 && _threshold <= _committee.length, "bad threshold");
        // honest majority: a threshold above half the committee means the corrupt minority
        // (< threshold members) can never agree on anything by itself
        require(2 * _threshold > _committee.length, "threshold must be a majority");
        server = msg.sender;
        for (uint256 i = 0; i < _committee.length; i++) {
            require(_committee[i] != address(0), "zero member");
            require(!isMember[_committee[i]], "duplicate member");
            isMember[_committee[i]] = true;
            committee.push(_committee[i]);
        }
        threshold = _threshold;
    }

    function committeeSize() external view returns (uint256) {
        return committee.length;
    }

    function committeeList() external view returns (address[] memory) {
        return committee;
    }

    function nextStandby() external view returns (address) {
        for (uint256 i = standbyNext; i < standby.length; i++) if (isStandby[standby[i]]) return standby[i];
        return address(0);
    }

    /// a member or standby tops up its stake
    function depositStake() external payable {
        require(isMember[msg.sender] || isStandby[msg.sender], "not member or standby");
        stakeOf[msg.sender] += msg.value;
        emit StakeDeposited(msg.sender, msg.value);
    }

    function joinStandby() external payable {
        require(!isMember[msg.sender] && !isStandby[msg.sender], "already in");
        require(stakeOf[msg.sender] == 0, "withdraw first");
        require(msg.value >= memberStake, "stake too small");
        isStandby[msg.sender] = true;
        stakeOf[msg.sender] = msg.value;
        standby.push(msg.sender);
        emit StandbyJoined(msg.sender, standby.length - 1);
    }

    /// a member votes to replace another one; `threshold` votes for the same (round, target,
    /// reason) under the same committee version replace it
    function voteReplace(uint256 round, address target, uint8 reason) external onlyMember {
        require(reason == 1 || reason == 2, "bad reason");
        require(isMember[target] && target != msg.sender, "bad target");
        bytes32 k = keccak256(abi.encode(committeeVersion, round, target, reason));
        require(!votedReplace[k][msg.sender], "already voted");
        votedReplace[k][msg.sender] = true;
        emit ReplaceVote(round, msg.sender, target, reason);
        if (++replaceVotes[k] == threshold) _replace(round, target, reason);
    }

    function _replace(uint256 round, address target, uint8 reason) internal {
        while (standbyNext < standby.length && !isStandby[standby[standbyNext]]) standbyNext++;
        require(standbyNext < standby.length, "no standby");
        uint256 seat;
        while (committee[seat] != target) seat++;
        uint256 cut = reason == 1 ? stakeOf[target] : (offlineFee < stakeOf[target] ? offlineFee : stakeOf[target]);
        stakeOf[target] -= cut;
        slashedTotal += cut;
        isMember[target] = false;
        address nw = standby[standbyNext++];
        isStandby[nw] = false;
        isMember[nw] = true;
        committee[seat] = nw;
        committeeVersion += 1;
        emit SeatChanged(committeeVersion, seat, target, nw, reason, round, cut);
    }

    /// a removed member or a waiting standby takes back what is left of its stake
    function withdrawStake() external {
        require(!isMember[msg.sender], "seated");
        if (isStandby[msg.sender]) {
            isStandby[msg.sender] = false;        // leaves the queue (skipped when its turn comes)
        }
        uint256 a = stakeOf[msg.sender];
        require(a > 0, "nothing");
        stakeOf[msg.sender] = 0;
        payable(msg.sender).transfer(a);
    }

    function _closeRound(uint256 round) internal {
        roundClosed[round] = true;
    }

    function postDeal(uint256 round, bytes calldata data) external onlyMember {
        require(!roundClosed[round], "round closed");
        require(dealHash[round][msg.sender] == bytes32(0), "already dealt");
        require(data.length > 0, "empty deal");
        dealHash[round][msg.sender] = keccak256(data);
        emit BeaconDeal(round, msg.sender, data);
    }

    function postComplaint(uint256 round, address dealer) external onlyMember {
        require(!roundClosed[round], "round closed");
        require(dealHash[round][dealer] != bytes32(0), "no deal");
        emit BeaconComplaint(round, msg.sender, dealer);
    }

    function answerComplaint(uint256 round, address member, bytes32 share) external onlyMember {
        require(!roundClosed[round], "round closed");
        require(dealHash[round][msg.sender] != bytes32(0), "no deal");
        emit BeaconAnswer(round, msg.sender, member, share);
    }

    function postReveal(uint256 round, bytes32 secret) external onlyMember {
        require(roundClosed[round], "round open");
        require(dealHash[round][msg.sender] != bytes32(0), "no deal");
        require(revealOf[round][msg.sender] == bytes32(0), "already revealed");
        revealOf[round][msg.sender] = secret;
        emit BeaconReveal(round, msg.sender, secret);
    }

    function postReconShare(uint256 round, address dealer, bytes32 share) external onlyMember {
        require(roundClosed[round], "round open");
        require(dealHash[round][dealer] != bytes32(0), "no deal");
        emit BeaconRecon(round, msg.sender, dealer, share);
    }

    function postAnchor(uint256 round, uint8 phase, bytes32 digest) external onlyServer {
        require(phase < 4, "bad phase");
        require(digest != bytes32(0), "empty digest");
        require(anchorOf[round][phase] == bytes32(0), "already anchored");
        if (phase >= 2) require(roundClosed[round], "round open");
        else if (phase == 0) require(!roundClosed[round], "round closed");
        anchorOf[round][phase] = digest;
        emit Anchor(round, phase, digest);
    }

    function postOutcome(uint256 round, bool sumCheck) external onlyServer {
        require(roundClosed[round], "round open");
        emit RoundOutcome(round, sumCheck);
    }
}
