pragma circom 2.1.6;

/*
 * C2 (hardened): shared templates for the anonymous-reputation circuits.
 *
 * Domain tags (first Poseidon input) keep every hash in its own domain. Merkle nodes are
 * Poseidon(2) of the children; every leaf is a tagged Poseidon of arity >= 3, so a leaf can
 * never be read as a node (different Poseidon instance).
 *
 *   T_ID     1   identity commitment      idc   = P(1, sk)
 *   T_MEMBER 2   member-tree leaf         leaf  = P(2, idc, regRound)         (built by the contract)
 *   T_STATE  3   reputation state leaf    S     = P(3, sk, rep, epoch, regRound, salt, acc)
 *                acc = rounds accepted in the epoch that produced this state (0 after join):
 *                the work a reward is paid for (an idle account has acc = 0 and cannot claim)
 *   T_SN     4   state nullifier          SN    = P(4, sk, epoch)            (one update per epoch)
 *   T_UP     5   upload nullifier         N_r   = low248(P(5, sk, round))    (pseudonym of round r)
 *   T_JOIN   6   join nullifier           JN    = P(6, sk)
 *   T_TAG    7   collusion tag            tag   = low60(P(7, sk))            (only inside the MPC; 60 bits
 *                so the MPC can compare tags with 64-bit secret comparisons)
 *   T_LINK   8   tag commitment           LC    = P(8, tag, rho)
 *   T_VLEAF  9   verdict-tree leaf        P(9, key, verdict)
 *   T_CLAIM 10   reward-claim nullifier   CN    = P(10, sk, epoch)
 *
 * Reputation is an integer in [0, SCALE], SCALE = 10^6 (< 2^20). Rule per round:
 *   accepted  r <- floor((BN r + (BD - BN) SCALE) / BD)      (beta = BN/BD)
 *   rejected  r <- floor(PN r / PD)                          (penalty = PN/PD)
 *   absent    r <- r
 */
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/bitify.circom";
include "../node_modules/circomlib/circuits/mux1.circom";

// Root of a binary Merkle tree (Poseidon(2) nodes) from a leaf, its index bits and siblings.
template MerkleRoot(D) {
    signal input leaf;
    signal input index;          // leaf position, 0 .. 2^D - 1
    signal input siblings[D];
    signal output root;

    component bits = Num2Bits(D);    // also forces index < 2^D
    bits.in <== index;
    component h[D];
    component mux[D];
    signal cur[D + 1];
    cur[0] <== leaf;
    for (var i = 0; i < D; i++) {
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== cur[i];        // bit 0: we are the left child
        mux[i].c[0][1] <== siblings[i];
        mux[i].c[1][0] <== siblings[i];
        mux[i].c[1][1] <== cur[i];
        mux[i].s <== bits.out[i];
        h[i] = Poseidon(2);
        h[i].inputs[0] <== mux[i].out[0];
        h[i].inputs[1] <== mux[i].out[1];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[D];
}

// Low 248 bits of a field element, with the canonical (alias-checked) bit decomposition, so
// the result is a function of the input (a prover cannot pick x + p's bits instead).
template Low248() {
    signal input in;
    signal output out;
    component b = Num2Bits_strict();
    b.in <== in;
    component n = Bits2Num(248);
    for (var i = 0; i < 248; i++) n.in[i] <== b.out[i];
    out <== n.out;
}

// Low 60 bits of a field element (canonical decomposition, as Low248).
template Low60() {
    signal input in;
    signal output out;
    component b = Num2Bits_strict();
    b.in <== in;
    component n = Bits2Num(60);
    for (var i = 0; i < 60; i++) n.in[i] <== b.out[i];
    out <== n.out;
}

// Upload nullifier (the round pseudonym): low248(Poseidon(5, sk, round)).
template UploadNullifier() {
    signal input sk;
    signal input round;
    signal output out;
    component h = Poseidon(3);
    h.inputs[0] <== 5;
    h.inputs[1] <== sk;
    h.inputs[2] <== round;
    component lo = Low248();
    lo.in <== h.out;
    out <== lo.out;
}

template StateLeaf() {
    signal input sk;
    signal input rep;
    signal input epoch;
    signal input regRound;
    signal input salt;
    signal input acc;
    signal output out;
    component h = Poseidon(7);
    h.inputs[0] <== 3;
    h.inputs[1] <== sk;
    h.inputs[2] <== rep;
    h.inputs[3] <== epoch;
    h.inputs[4] <== regRound;
    h.inputs[5] <== salt;
    h.inputs[6] <== acc;
    out <== h.out;
}

// floor(num / D) for a constant D, with quotient range-checked to QBITS bits (so a wrong
// remainder cannot give a "quotient" that wraps around the field).
template DivConst(D, QBITS, RBITS) {
    signal input num;
    signal output q;
    signal rem;
    q <-- num \ D;
    rem <-- num % D;
    num === q * D + rem;
    component qr = Num2Bits(QBITS);
    qr.in <== q;
    component rr = LessThan(RBITS);
    rr.in[0] <== rem;
    rr.in[1] <== D;
    rr.out === 1;
}

// One reputation step. v: 0 absent, 1 accepted, 2 rejected (v must already be in {0,1,2}).
template RepStep(SCALE, BN, BD, PN, PD) {
    signal input r;
    signal input v;
    signal output out;

    component acc = IsEqual();
    acc.in[0] <== v;
    acc.in[1] <== 1;
    component rej = IsEqual();
    rej.in[0] <== v;
    rej.in[1] <== 2;

    component dA = DivConst(BD, 21, 16);
    dA.num <== BN * r + (BD - BN) * SCALE;
    component dR = DivConst(PD, 21, 16);
    dR.num <== PN * r;

    signal a <== acc.out * dA.q;
    signal b <== rej.out * dR.q;
    signal keep <== (1 - acc.out - rej.out) * r;
    out <== a + b + keep;
}

/*
 * Verdict of nullifier N in one round's verdict tree.
 *
 * The committee builds the tree from the round's recorded uploads, sorted by key, between two
 * sentinels: key 0 at index 0 and key MAX = 2^248 - 1 after the last real leaf (padding leaves
 * are also MAX). Leaf = P(9, key, verdict), verdict 1 accepted / 2 rejected (sentinels 0).
 *
 * The prover gives two ADJACENT leaves (lo at index i, hi at i + 1) with key_lo <= N < key_hi.
 *   key_lo == N  -> N uploaded in this round; its verdict is v_lo (must be 1 or 2)
 *   key_lo <  N  -> N is not in the tree (no upload): verdict 0
 * Because the keys are strictly increasing, there is exactly one such i, so a client cannot hide
 * a rejection by "proving absence".
 */
template VerdictLookup(DV) {
    signal input root;
    signal input key;                // N, < 2^248
    signal input idxLo;
    signal input keyLo;
    signal input vLo;
    signal input pathLo[DV];
    signal input keyHi;
    signal input vHi;
    signal input pathHi[DV];
    signal output verdict;

    component leafLo = Poseidon(3);
    leafLo.inputs[0] <== 9;
    leafLo.inputs[1] <== keyLo;
    leafLo.inputs[2] <== vLo;
    component leafHi = Poseidon(3);
    leafHi.inputs[0] <== 9;
    leafHi.inputs[1] <== keyHi;
    leafHi.inputs[2] <== vHi;

    component mLo = MerkleRoot(DV);
    mLo.leaf <== leafLo.out;
    mLo.index <== idxLo;
    for (var i = 0; i < DV; i++) mLo.siblings[i] <== pathLo[i];
    mLo.root === root;
    component mHi = MerkleRoot(DV);          // Num2Bits(DV) inside: idxLo + 1 < 2^DV
    mHi.leaf <== leafHi.out;
    mHi.index <== idxLo + 1;
    for (var i = 0; i < DV; i++) mHi.siblings[i] <== pathHi[i];
    mHi.root === root;

    // range: all keys < 2^248 (comparators need it)
    component rk = Num2Bits(248);
    rk.in <== key;
    component rlo = Num2Bits(248);
    rlo.in <== keyLo;
    component rhi = Num2Bits(248);
    rhi.in <== keyHi;

    component le = LessEqThan(248);
    le.in[0] <== keyLo;
    le.in[1] <== key;
    le.out === 1;
    component lt = LessThan(248);
    lt.in[0] <== key;
    lt.in[1] <== keyHi;
    lt.out === 1;

    component present = IsEqual();
    present.in[0] <== keyLo;
    present.in[1] <== key;
    // a present leaf must carry verdict 1 or 2
    signal t1 <== present.out * (vLo - 1);
    t1 * (vLo - 2) === 0;
    verdict <== present.out * vLo;
}

// 1 + [rep >= thr1] + [rep >= thr2]  (callers ensure rep >= the base threshold)
template Tier() {
    signal input rep;
    signal input thr1;
    signal input thr2;
    signal output out;
    component g1 = GreaterEqThan(21);
    g1.in[0] <== rep;
    g1.in[1] <== thr1;
    component g2 = GreaterEqThan(21);
    g2.in[0] <== rep;
    g2.in[1] <== thr2;
    out <== 1 + g1.out + g2.out;
}
