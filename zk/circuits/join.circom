pragma circom 2.1.6;
include "lib.circom";

/*
 * Join: turn a registered account into its first reputation state, without saying which
 * registration it is.
 *   public   memberRoot, epoch (current, set by the contract), initRep, joinNullifier, newState
 *   private  sk, regRound, member index + path, salt
 *   proves   P(2, P(1, sk), regRound) is a leaf of the member tree (the contract built it at
 *            register time, so regRound is the true registration round);
 *            joinNullifier = P(6, sk)  (one join per account);
 *            newState = StateLeaf(sk, initRep, epoch, regRound, salt, acc = 0)
 */
template Join(DM) {
    signal input memberRoot;
    signal input epoch;
    signal input initRep;
    signal input joinNullifier;
    signal input newState;

    signal input sk;
    signal input regRound;
    signal input memberIndex;
    signal input memberPath[DM];
    signal input salt;

    component rr = Num2Bits(32);
    rr.in <== regRound;

    component idc = Poseidon(2);
    idc.inputs[0] <== 1;
    idc.inputs[1] <== sk;
    component leaf = Poseidon(3);
    leaf.inputs[0] <== 2;
    leaf.inputs[1] <== idc.out;
    leaf.inputs[2] <== regRound;
    component m = MerkleRoot(DM);
    m.leaf <== leaf.out;
    m.index <== memberIndex;
    for (var i = 0; i < DM; i++) m.siblings[i] <== memberPath[i];
    m.root === memberRoot;

    component jn = Poseidon(2);
    jn.inputs[0] <== 6;
    jn.inputs[1] <== sk;
    jn.out === joinNullifier;

    component s = StateLeaf();
    s.sk <== sk;
    s.rep <== initRep;
    s.epoch <== epoch;
    s.regRound <== regRound;
    s.salt <== salt;
    s.acc <== 0;
    s.out === newState;
}

component main {public [memberRoot, epoch, initRep, joinNullifier, newState]} = Join(10);
