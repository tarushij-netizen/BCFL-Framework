pragma circom 2.1.6;
include "lib.circom";

/*
 * Claim: the reward for epoch e, paid only after a vesting period of V epochs.
 *   public   stateRoot, epoch (= e), claimNullifier, rewardTau, rt1, rt2, tier, work, signalHash
 *   private  sk, regRound, and for k = 0..V-1 the state after epoch e + k: rep_k, salt_k, acc_k,
 *            index + path
 *   proves   StateLeaf(sk, rep_k, e + 1 + k, regRound, salt_k, acc_k) is in the state tree for every k
 *              (there is exactly one state per account and epoch, so these are THE states);
 *            rep_k >= rewardTau for every k: a client that turns malicious during vesting
 *              (sleeper / on-off) loses the rewards it had not yet vested;
 *            tier = 1 + [rep_0 >= rt1] + [rep_0 >= rt2];
 *            work = acc_0 >= 1: rounds of epoch e in which the client was accepted. An idle
 *              account (no accepted upload in e, e.g. an idle Sybil or a fresh join) cannot claim.
 *              The contract pays in proportion to tierWeight(tier) * work (contribution);
 *            claimNullifier = P(10, sk, e): one claim per account and epoch;
 *            signalHash binds the payout address (the claim cannot be redirected).
 */
template Claim(DS, V) {
    signal input stateRoot;
    signal input epoch;
    signal input claimNullifier;
    signal input rewardTau;
    signal input rt1;
    signal input rt2;
    signal input tier;
    signal input work;
    signal input signalHash;

    signal input sk;
    signal input regRound;
    signal input rep[V];
    signal input salt[V];
    signal input acc[V];
    signal input stateIndex[V];
    signal input statePath[V][DS];

    component rd = Num2Bits(32);
    rd.in <== epoch;

    component rr[V];
    component s[V];
    component m[V];
    component ok[V];
    for (var k = 0; k < V; k++) {
        rr[k] = Num2Bits(20);
        rr[k].in <== rep[k];
        s[k] = StateLeaf();
        s[k].sk <== sk;
        s[k].rep <== rep[k];
        s[k].epoch <== epoch + 1 + k;
        s[k].regRound <== regRound;
        s[k].salt <== salt[k];
        s[k].acc <== acc[k];
        m[k] = MerkleRoot(DS);
        m[k].leaf <== s[k].out;
        m[k].index <== stateIndex[k];
        for (var i = 0; i < DS; i++) m[k].siblings[i] <== statePath[k][i];
        m[k].root === stateRoot;
        ok[k] = GreaterEqThan(21);
        ok[k].in[0] <== rep[k];
        ok[k].in[1] <== rewardTau;
        ok[k].out === 1;
    }

    component t = Tier();
    t.rep <== rep[0];
    t.thr1 <== rt1;
    t.thr2 <== rt2;
    t.out === tier;

    acc[0] === work;
    component idle = IsZero();
    idle.in <== work;
    idle.out === 0;

    component cn = Poseidon(3);
    cn.inputs[0] <== 10;
    cn.inputs[1] <== sk;
    cn.inputs[2] <== epoch;
    cn.out === claimNullifier;

    signal sq <== signalHash * signalHash;
}

// vesting V = 3 epochs (15 rounds), state tree depth 16
component main {public [stateRoot, epoch, claimNullifier, rewardTau, rt1, rt2, tier, work, signalHash]} = Claim(16, 3);
