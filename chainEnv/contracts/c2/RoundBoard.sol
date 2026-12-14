// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/*
 * The round bulletin board of hardened C1 (beacon deals, complaints, reveals, reconstruction
 * shares, anchors, outcome), unchanged from ReputationLedger.sol so the C1 code works against
 * either ledger. A contract that inherits it decides when a round closes (_closeRound).
 *
 * While a round is open, members post beacon deals, complaints and answers. Once it is closed
 * (the round's uploads are fixed), they post reveals and reconstruction shares, so the round's
 * sketch seed cannot exist while any upload can still change. Deal data travels in events, with
 * only its hash in storage; group checks (Ristretto255) are done off chain by every reader.
 */
abstract contract RoundBoard {
    address public server;
    mapping(address => bool) public isMember;
    address[] public committee;
    uint256 public threshold;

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

    modifier onlyServer() {
        require(msg.sender == server, "only server");
        _;
    }
    modifier onlyMember() {
        require(isMember[msg.sender], "only committee");
        _;
    }

    constructor(address[] memory _committee, uint256 _threshold) {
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
