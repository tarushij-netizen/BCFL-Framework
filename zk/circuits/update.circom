pragma circom 2.1.6;
include "lib.circom";

/*
 * Update (end of epoch e): apply every verdict of epoch e to the client's reputation and
 * publish the next state, or (isExit = 1) leave the system and get the stake back.
 *   public   stateRoot, epoch, verdictRoots[E], stateNullifier, newState,
 *            isExit, exitTau, exitOk, signalHash
 *   private  sk, rep, regRound, salt, acc, state index + path, newSalt,
 *            for each round j: the two adjacent verdict-tree leaves around N_j and their paths
 *   proves   StateLeaf(sk, rep, epoch, regRound, salt, acc) is in the state tree;
 *            stateNullifier = P(4, sk, epoch): one update (or exit) per account per epoch, so
 *              there is exactly one state per account and epoch;
 *            for every round r = epoch*E + j the verdict of N_r = low248(P(5, sk, r)) in that
 *              round's tree is applied (present: accepted/rejected; absent: no upload) -- a
 *              rejection cannot be skipped;
 *            newState = StateLeaf(sk, rep', epoch + 1, regRound, newSalt, acc'),
 *              acc' = number of rounds of this epoch in which N_r was accepted;
 *            exitOk = isExit * [rep' >= exitTau]  (0 on a normal update, so nothing leaks)
 * The on-chain reputation is only ever a hiding commitment: observers never see rep.
 */
template Update(DS, DV, E, SCALE, BN, BD, PN, PD) {
    signal input stateRoot;
    signal input epoch;
    signal input verdictRoots[E];
    signal input stateNullifier;
    signal input newState;
    signal input isExit;
    signal input exitTau;
    signal input exitOk;
    signal input signalHash;

    signal input sk;
    signal input rep;
    signal input regRound;
    signal input salt;
    signal input acc;
    signal input stateIndex;
    signal input statePath[DS];
    signal input newSalt;
    signal input idxLo[E];
    signal input keyLo[E];
    signal input vLo[E];
    signal input pathLo[E][DV];
    signal input keyHi[E];
    signal input vHi[E];
    signal input pathHi[E][DV];

    component rr = Num2Bits(20);
    rr.in <== rep;
    component rd = Num2Bits(32);
    rd.in <== epoch;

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

    component sn = Poseidon(3);
    sn.inputs[0] <== 4;
    sn.inputs[1] <== sk;
    sn.inputs[2] <== epoch;
    sn.out === stateNullifier;

    component nul[E];
    component look[E];
    component step[E];
    component isAcc[E];
    signal r[E + 1];
    signal a[E + 1];
    r[0] <== rep;
    a[0] <== 0;
    for (var j = 0; j < E; j++) {
        nul[j] = UploadNullifier();
        nul[j].sk <== sk;
        nul[j].round <== epoch * E + j;
        look[j] = VerdictLookup(DV);
        look[j].root <== verdictRoots[j];
        look[j].key <== nul[j].out;
        look[j].idxLo <== idxLo[j];
        look[j].keyLo <== keyLo[j];
        look[j].vLo <== vLo[j];
        look[j].keyHi <== keyHi[j];
        look[j].vHi <== vHi[j];
        for (var i = 0; i < DV; i++) {
            look[j].pathLo[i] <== pathLo[j][i];
            look[j].pathHi[i] <== pathHi[j][i];
        }
        step[j] = RepStep(SCALE, BN, BD, PN, PD);
        step[j].r <== r[j];
        step[j].v <== look[j].verdict;
        r[j + 1] <== step[j].out;
        isAcc[j] = IsEqual();
        isAcc[j].in[0] <== look[j].verdict;
        isAcc[j].in[1] <== 1;
        a[j + 1] <== a[j] + isAcc[j].out;
    }

    component ns = StateLeaf();
    ns.sk <== sk;
    ns.rep <== r[E];
    ns.epoch <== epoch + 1;
    ns.regRound <== regRound;
    ns.salt <== newSalt;
    ns.acc <== a[E];
    ns.out === newState;

    isExit * (isExit - 1) === 0;
    component ge = GreaterEqThan(21);
    ge.in[0] <== r[E];
    ge.in[1] <== exitTau;
    exitOk === isExit * ge.out;

    signal sq <== signalHash * signalHash;
}

// E = 5 rounds per epoch, beta = 7/10, penalty = 1/2 (the C3 rule), state tree depth 16,
// verdict trees depth 7 (up to 126 uploads per round)
component main {public [stateRoot, epoch, verdictRoots, stateNullifier, newState,
                        isExit, exitTau, exitOk, signalHash]} = Update(16, 7, 5, 1000000, 7, 10, 1, 2);
