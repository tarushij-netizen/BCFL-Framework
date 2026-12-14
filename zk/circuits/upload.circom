pragma circom 2.1.6;
include "lib.circom";

/*
 * Upload: attached to a client's upload in round `round` of epoch `epoch`.
 *   public   stateRoot, round, epoch, nullifier, signalHash, linkCommit,
 *            tauAgg, probation, thr1, thr2, tier
 *   private  sk, rep, regRound, salt, acc, state index + path, rho
 *   proves   StateLeaf(sk, rep, epoch, regRound, salt, acc) is in the state tree: the client holds
 *              this epoch's state (an account that skipped its update cannot upload);
 *            rep >= tauAgg  (reputation gate of C3) and tier = 1 + [rep>=thr1] + [rep>=thr2];
 *            probation: regRound == 0 (present from the start) or round >= regRound + probation;
 *            nullifier = low248(P(5, sk, round))  (the round pseudonym; one upload per round);
 *            linkCommit = P(8, P(7, sk), rho): binds the collusion tag the client secret-shares
 *              to the committee MPC (the MPC recomputes it), without revealing it;
 *            signalHash is bound to the proof: hash of the upload commitment and the round's
 *              DH and signing keys, so the proof cannot be moved to another upload.
 */
template Upload(DS) {
    signal input stateRoot;
    signal input round;
    signal input epoch;
    signal input nullifier;
    signal input signalHash;
    signal input linkCommit;
    signal input tauAgg;
    signal input probation;
    signal input thr1;
    signal input thr2;
    signal input tier;

    signal input sk;
    signal input rep;
    signal input regRound;
    signal input salt;
    signal input acc;
    signal input stateIndex;
    signal input statePath[DS];
    signal input rho;

    component rr = Num2Bits(20);
    rr.in <== rep;
    component rg = Num2Bits(32);
    rg.in <== regRound;
    component rd = Num2Bits(32);
    rd.in <== round;

    component s = StateLeaf();
    s.sk <== sk;
    s.rep <== rep;
    s.epoch <== epoch;
    s.regRound <== regRound;
    s.salt <== salt;
    s.acc <== acc;
    component m = MerkleRoot(DS);
    m.leaf <== s.out;
    m.index <== stateIndex;
    for (var i = 0; i < DS; i++) m.siblings[i] <== statePath[i];
    m.root === stateRoot;

    component gate = GreaterEqThan(21);
    gate.in[0] <== rep;
    gate.in[1] <== tauAgg;
    gate.out === 1;
    component t = Tier();
    t.rep <== rep;
    t.thr1 <== thr1;
    t.thr2 <== thr2;
    t.out === tier;

    component z = IsZero();
    z.in <== regRound;
    component late = GreaterEqThan(33);
    late.in[0] <== round;
    late.in[1] <== regRound + probation;
    signal both <== z.out * late.out;
    z.out + late.out - both === 1;

    component n = UploadNullifier();
    n.sk <== sk;
    n.round <== round;
    n.out === nullifier;

    component tag = Poseidon(2);
    tag.inputs[0] <== 7;
    tag.inputs[1] <== sk;
    component lc = Poseidon(3);
    lc.inputs[0] <== 8;
    lc.inputs[1] <== tag.out;
    lc.inputs[2] <== rho;
    lc.out === linkCommit;

    signal sq <== signalHash * signalHash;
}

component main {public [stateRoot, round, epoch, nullifier, signalHash, linkCommit,
                        tauAgg, probation, thr1, thr2, tier]} = Upload(16);
