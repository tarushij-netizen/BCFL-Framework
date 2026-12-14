# C2 hardening — anonymous reputation circuits (Phase 1)

C2 used to keep the pseudonym → account link somewhere: the server (client index), the committee
(link escrow opened every epoch) and, through the published per-account reputation, every chain
reader (with β = 0.7, penalty 0.5, 5-round epochs, all 32 verdict sequences give distinct values).
In the hardened design **nobody holds that link**. A client's reputation lives on chain only as a
hiding commitment, and the client proves every step with a Groth16 proof (DARTIC-style
reputation binding).

## Circuits (`circuits/`, circom 2.2.2, `--O2`)

| circuit | proves | constraints | public inputs | prove (s) | verifyProof gas |
|---|---|---|---|---|---|
| `join` | registered account → first state, rep = initRep, regRound from the member leaf | 3,569 | 5 | 0.8 | 244,748 |
| `upload` | current-epoch state, rep ≥ τ_agg, tier, probation, round nullifier, MPC link commitment, signal binding | 5,721 | 11 | 0.8 | 285,530 |
| `update` | applies every verdict of the epoch (present / absent via sorted verdict tree), next state, or exit with `exitOk` | 35,074 | 13 | 3.8 | 300,808 |
| `claim` | states after e .. e+V−1 all ≥ τ_reward (vesting), tier, work = accepted rounds ≥ 1 | 13,257 | 9 | 1.6 | 271,572 |

Proving times: snarkjs in Node, 2 CPU cores. Gas: solc 0.8.21, optimizer 200 runs, EVM in ganache.

### Values and hashes (Poseidon, BN254)

```
idc    = P(1, sk)                                  member leaf = P(2, idc, regRound)  (contract)
state  = P(3, sk, rep, epoch, regRound, salt, acc) acc = rounds accepted in the epoch that produced it
SN     = P(4, sk, epoch)                           one update/exit per account and epoch
N_r    = low248(P(5, sk, r))                       round pseudonym (upload nullifier)
JN     = P(6, sk)                                  one join per account
tag    = P(7, sk),  LC = P(8, tag, rho)            collusion tag, shared only into the MPC
vleaf  = P(9, key, verdict)                        verdict-tree leaf
CN     = P(10, sk, epoch)                          one claim per account and epoch
```

Reputation is an integer in [0, 10^6]. Per round: accepted `r ← ⌊(7r + 3·10^6)/10⌋`, rejected
`r ← ⌊r/2⌋`, absent `r ← r`. This is the C3 rule in fixed point (max difference to the float rule
over 60 random verdicts: 1.9e-6).

### Verdict trees

The committee builds one tree per round from the recorded uploads, sorted by key between the
sentinels 0 and 2^248 − 1. The members attest its root on chain. To look up N, a client opens two
**adjacent** leaves with `key_lo ≤ N < key_hi`. If `key_lo = N`, the verdict is that leaf's 1 or 2.
Otherwise N had no upload. Keys are strictly increasing, so only one pair satisfies the condition,
and a client cannot hide a rejection by "proving absence".

### Compile-time parameters

| parameter | value |
|---|---|
| E (rounds per epoch) | 5 |
| V (vesting epochs) | 3 |
| state tree depth | 16 |
| member tree depth | 10 |
| verdict tree depth | 7 (126 uploads per round) |

The contract supplies the thresholds as public inputs: τ_agg, tier thresholds, probation, initRep,
τ_reward, exit τ.

## Trusted setup (`scripts/ceremony.sh`)

The Groth16 setup is a multi-party ceremony among the 5 committee members:
- **Phase 1:** powers of tau, 2^16, with 5 contributions and a random beacon.
- **Phase 2:** one per circuit, again with 5 contributions and a beacon.

Every step is verified (`Powers of Tau Ok!`, `ZKey Ok!` for all four circuits). The setup is sound
if at least one contributor destroyed its randomness. Under the committee's honest-majority
assumption, at least 3 did. The contribution hashes are in `build/ceremony_transcript.txt`.

In this run the five members contributed one after another on one machine. In a deployment, each
member runs the same `contribute` command on its own machine.

## Files

- `circuits/`: `lib.circom` (Merkle, Low248, DivConst, RepStep, VerdictLookup, Tier), `join`, `upload`, `update`, `claim`
- `build/`: r1cs, wasm witness generators, `keys/*.zkey` and `*_vkey.json` from the ceremony
- `../chainEnv/contracts/c2/verifiers/*Verifier.sol`: on-chain verifiers (written by the ceremony into the Brownie project; AnonLedger calls them)
- `scripts/`:
  - `build.sh`: compile the circuits
  - `ceremony.sh`: run the setup
  - `prove.mjs`: prover service used by `secure/groth16.py`
  - `evm_check.mjs`: check the verifiers on an EVM
  - `vectors.mjs`: Poseidon test vectors
- `../secure/poseidon.py`: Poseidon identical to circomlib
- `../chainfl/zkstate.py`: client wallet, trees, rule and circuit inputs (the Python mirror)
- `../test_c2_p1.py`: 51 checks in six sections:
  - Python reference
  - honest clients
  - 23 cheating attempts
  - Groth16 with the ceremony keys
  - malicious prover at R1CS level
  - verifiers on an EVM

## Running

```
cd zk && npm install            # snarkjs, circomlib, circomlibjs, solc, ganache, ethers
bash scripts/build.sh           # only if a circuit changes (needs circom 2.2.2), then:
bash scripts/ceremony.sh        # new keys (about 1 h on 2 cores)
cd .. && python test_c2_p1.py   # expects 51/51
```

## Assumptions

The threat model states these assumptions:
- Uploads, proofs and claims reach the server over an anonymous channel (Tor or a mixnet), as
  Semaphore, Zcash and DARTIC assume.
- The committee has an honest majority (n = 5, at most 2 corrupt).
- With 10 clients, the anonymity set is at most 10, and revealing the tier makes it smaller.
  Phase 5 measures this.

---

# Phase 2: the ledger (`chainEnv/contracts/c2/AnonLedger.sol`)

AnonLedger replaces ReputationLedger and the link escrow. It keeps the C1 bulletin board (`RoundBoard.sol`, unchanged) and checks every reputation step with the Phase 1 verifiers.

| step | who sends it | what the contract checks |
|---|---|---|
| `register(idc)` | registration account | exact stake; builds the member leaf P(2, idc, regRound) itself, so probation counts from the true round |
| `join` | relayer | member root known, join nullifier unused, join proof (rep = initRep, epoch = now) |
| `submitUploads(round, …)` | server | open round, state root known, nullifier unused this round, upload proof with signal = keccak(uploadHash) mod p |
| `closeRound` | server | fixes the uploads (C1 commit-first), opens the next round |
| `postVerdictRoot(round, root, verdicts)` | committee member | round closed, one vote per member, one verdict byte per upload. Final when `threshold` members (a majority, enforced in the constructor) post the same root. The server cannot post verdicts. |
| `update` | relayer | epoch final, state nullifier unused, update proof against the epoch's E final roots |
| `exit(…, recipient)` | relayer | as update, with isExit = 1. The stake goes back to `recipient` if exitOk, otherwise to the pool. The spent state can never be updated again. |
| `fund(epoch)` | anyone | adds to that epoch's pool |
| `claim(epoch, …, recipient)` | relayer | accepted during epochs [e+V, e+V+claimWindow), claim nullifier unused, claim proof. Weight = tierWeight[tier] × work. |
| `withdraw(epoch, claimNullifier)` | anyone | after the claim window: pays pool × weight / total weight to the bound recipient, O(1) per claim |
| `rollover(epoch)` | anyone | after the withdraw window: the unpaid remainder moves to the current pool |

Notes on the design:

- **Every past root stays valid.** Leaves are never removed and every use of a leaf is guarded by a nullifier, so a proof built a moment ago is not invalidated by another client's insert.
- **Clients rebuild verdict trees themselves.** Each member's vote carries the verdict list. A client builds the tree from a list that gives the final root.
- **Poseidon on chain** is poseidon-solidity 0.0.5 (MIT), with the same constants as circomlib.

`chainfl/anonledger.py` is the Python side:
- deploy
- `ChainView`, which rebuilds the member, state and verdict trees from events only
- `AnonClient`, one per wallet
- server and committee helpers

`test_c2_p2.py` runs on Anvil through Brownie. It has 53 checks over 25 rounds and 6 clients (honest, attacker, sleeper, late joiner), including:
- 2 malicious committee members voting a fake root
- a server trying to post verdicts or relay a moved proof
- replayed nullifiers, skipped updates, early claims and payouts
- exit with and without refund
- a second ledger for the reward timeline

Gas (Anvil, solc 0.8.21, istanbul):

| operation | gas |
|---|---|
| register | 574k |
| join | 940k |
| upload (per upload) | 304k |
| closeRound | 55k |
| postVerdictRoot | 86k |
| update | 1.00M |
| exit | 398k |
| claim | 373k |
| withdraw | 107k |

Update and join are dominated by the 16-level Poseidon insert (about 40k per hash through the library call).

Still in the threat model as assumptions, not fixed here:
- The server can censor (leave out) uploads. That is liveness, not integrity: it cannot forge or change any.
- Members are not paid for gas.
