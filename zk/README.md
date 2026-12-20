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
| `upload` | current-epoch state, tier (0 if rep < τ_agg or on probation: screened, not aggregated), round nullifier, MPC link commitment, signal binding | 6,238 | 11 | 0.8 | 285,530 |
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

### Tier 0 (changed in Phase 3)

The first version of `upload` refused any client with rep < τ_agg, and any client on probation.
That broke C3: a client below τ_agg could never upload again, so its reputation could never recover.
Two false rejections (0.75 → 0.375 → 0.19) were enough to lock an honest client out for good.

The circuit now proves tier = eligible × ([rep ≥ τ_agg] + [rep ≥ thr1] + [rep ≥ thr2]), where
eligible = 0 while the client is on probation. A tier-0 upload is screened and gets a verdict, so the
reputation moves as in C3, but it is not aggregated. Only the upload circuit's phase 2 was redone,
on the same powers of tau (appended to the transcript).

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
- `../test_c2_p1.py`: 53 checks in six sections:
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
cd .. && python test_c2_p1.py   # expects 53/53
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

`test_c2_p2.py` runs on Anvil through Brownie. It has 54 checks over 25 rounds and 6 clients (honest, attacker, sleeper, late joiner), including:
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

---

# Phase 3: C2 in the hardened round (`chainfl/anonsystem.py`, `sketchSecAgg.py`, `mpc/bcfl_screen.mpc`)

`--onchain` now runs C2 (it needs `--aggregator repsketch --secagg hardened`). One round:

1. **begin_round.** Every client makes fresh round keys (Ed25519 signing, X25519 box) and proves
   the upload circuit with signal = keccak(roundKeyHash), roundKeyHash = keccak("bcfl-roundkeys" |
   round | keys). The server submits the proofs. The round's participants are the recorded uploads.
   The slot order is the nullifier order, so it changes every round.
2. **The hardened C1 round runs on slots.**
   - The registry takes the round's keys per slot (`Registry.set_round_clients`), and VSS boxes and
     signatures use them. No client has a long-term key.
   - The server holds no reputation. The weight is the middle of the proved tier's reputation
     interval, and tier 0 is screened but not aggregated.
   - `commit_uploads` closes the round on chain before the beacon reveals.
3. **end_round.**
   - The committee posts the verdict root: accepted if the slot passed every check (screening,
     class, collusion, ZK, tag), rejected otherwise. A round stopped by honest parties gets the
     empty tree (void: no reputation moves).
   - At an epoch end every client updates its state, then the claims and payouts whose windows are
     open are made.
   - Whitewashing means a new account and stake. The circuit puts it on probation (tier 0).

**Collusion check by secret tag (`--screening mpc`).** Each slot's tag (low60 of P(7, sk)) and the
ρ of its upload proof enter the MPC as secret input (Phase 4: as additive shares from the committee
members, see below). The MPC computes Poseidon(8, tag, ρ) and reveals it. The committee attests it,
and it must equal the slot's on-chain linkCommit; otherwise the slot is left out of the round.

The MPC keeps the last W−1 rounds' slot tags and cosine matrices (secret). It matches this round's
slots to them by secret tag equality, sums the matched cosines, and decides "judged" inside.
Neither a table index nor a match is revealed.

The MPC runs in the BN254 scalar field (Poseidon inside, `-F 254`, parties `-P r`) only in this
mode. Non-anonymous C1 runs keep the 128-bit field.

**Fixed on the way.** `zkSecAgg.verify_mpc` failed with MPC screening + ZK without
`--class-check` (the MPC then has no class input). It now checks only the mask relation there.

# Phase 4: clients and committee members as separate processes (`chainfl/c2agent.py`, `chainfl/anonprocs.py`)

`--onchain` now needs `--screening mpc` (with plaintext screening Task refuses to start), and runs
every C2 actor as its own OS process. The training process is only the coordinator (server and
relayer accounts).

| process | holds | does |
|---|---|---|
| client agent (one per client, `ClientAgent`) | its secret sk, all its states (current and whitewashed wallets), its registration and payout accounts, its prover, its own chain view | registers; proves join / upload / update / exit / claim; per round makes the round keys, secret-shares its tag and ρ, sends each member its share directly |
| member agent (one per member, `MemberAgent`) | its chain account, its MPC party (its stdin = its private input), its MPC observer client, the shares it received | inputs its shares to the MPC; computes the round's verdicts from its own MPC outputs and the chain; posts the verdict root and its C1 board posts from its own account |
| coordinator (`ProcessAnonSystem`) | server and relayer accounts, the clients' public one-round keys | submits uploads, closes rounds, relays joins/updates/claims/exits and the clients' C1 board posts, funds, withdraws |

Channels (`chainfl/c2net.py`): authenticated local sockets, a per-run key. The coordinator never
receives sk, a state, a tag, ρ or a share.

**Shares and their binding.** A client splits tag and ρ into one additive share per member (mod
r), with a salt each, and commits to every share: cm_p = P(11, tag_p, ρ_p, salt_p). The
commitments are appended to the round-key hash, so the upload proof's signal binds them on chain.
Member p checks the hash of what it received against the chain's uploadHash for that nullifier
(a share that does not match is dropped: input 0). In the MPC each member inputs its 3N values with
`sint.get_input_from(p)`; the MPC adds the shares, reveals h = P(8, tag, ρ) and every cm_p.

- **h ≠ linkCommit:** the client shared another tag than the one its proof binds. Its slot is not
  valid (left out, rejected).
- **cm_p ≠ the committed cm_p:** member p changed a share. The coordinator aborts the round and the
  members post the void verdict root (empty tree), so nobody's reputation moves. Every member sees
  this itself from its own observer output; nobody has to trust the coordinator for it.

**Verdicts by the members.** After the MPC's decision each member builds the verdict list itself:
accepted = slot present and valid (pres) & screen ok & class ok & not flagged & h = linkCommit
(from the chain). The coordinator's own accepted set is not used. A round the coordinator closed
in the MPC before screening, or that never reached the MPC, gets the void root.

**What still is a simplification.**

- Network anonymity stays an assumption (as in the threat model). The coordinator knows which
  socket is which agent; its code uses that only for the results (who was paid, for the reward
  table).
- ~~C1's in-round client role (masking, VSS boxes, signatures) is still simulated in the
  coordinator.~~ Done (R3, below).
- ~~The beacon dealers' secrets are still computed in the coordinator.~~ Done (R2, below).
- ~~The public "valid" input of the MPC comes from the coordinator.~~ The members check it
  themselves (R1, below).

**R1: the members check the MPC's public inputs themselves.** The coordinator feeds the MPC two
public inputs: which slots are in the round ("present"), and whose C1 ZK proof verified ("valid").
The MPC reveals their product per slot. Each member now computes these bits on its own:

1. **Board.** The coordinator relays the round's signed posts. The member checks every post's
   signature against pinned keys: committee and server keys pinned once, slot keys from the
   clients' own share messages, which the upload proof binds on chain. It then compares the
   digests for setup, uploads and outcome with the chain's anchors (`postAnchor`).
2. **Present.** It computes qualified (`qualified_clients`) and the pair liars (`pair_liars`,
   the verifying half of `ZKRound.pair_check`) from its own view.
3. **Valid.** It computes the seed (`seed_from_board`), and verifies every slot's proof
   (`ZKRound.verify_mpc`) against its own observer output.

If the MPC's bits differ from its own, the coordinator fed the MPC wrong inputs. The member then
posts the void root. The members' sum-check attestations were posted after the outcome anchor,
so they now have their own kind, `total_attest`, in the final group. Before, a later reader's
outcome check could not match.

**R2: keys, beacon dealers and attestations in the member processes.**

- Each member generates its signing key and its beacon box key in its own process. The registry
  holds the public keys the members report, and the coordinator keeps no member key.
- `RemoteBeacon` drives the beacon. Each member, in `MemberAgent.op_beacon`:
  1. draws and deals its own secret;
  2. decrypts its own shares and complains if needed;
  3. answers complaints against itself;
  4. checks the setup anchor on chain, then reveals;
  5. publishes its shares of a dealer that withholds.

  It signs its own posts and sends its own beacon transactions. Concurrent transactions get
  their own gas estimate, so they can share a block.
- The attestations of what the MPC revealed (tag hashes, ZK binding values, verdict bits, sum)
  are computed by each member from its own observer output and signed by it.

**R3: each client runs its own C1 part and trains in its own process.** Before R3 the training
process trained every client and ran C1's client steps with the one-round keys the agents handed
over, so it saw every plaintext update. Now the coordinator holds only the clients' public
one-round keys (signing, box, ZK commitment key) and sends no private key anywhere.

- **Training** (`chainfl/c2train.py`, `LocalTrainer`). The client agent loads the dataset and
  its own shard (the indices Task drew), builds the model, and trains on the global model it
  receives each round. Attacks (label flip, backdoor, sign flip, noise, free rider, on-off and
  sleeper schedules) and DP clipping/noise run there too. The server never gets a model update.
- **C1 client steps** (`chainfl/c1client.py`, `C1Client`, driven by `ClientAgent.op_c1`): VSS
  deal, complaints and answers, masked upload with ZK commitment, pair disputes (DLEQ), MPC
  input (the client's own data client sends its sketch to the 5 MPC parties and closes), the ZK
  proof, the reveal of its holder shares, the late liar check, and the check of the delivered
  global model. Before every step the agent rebuilds the board itself (`AgentBoard`: the relayed
  signed log, signatures against pinned keys, anchors from chain) and refuses if its view
  differs from an anchored digest. The slot keys it trusts are the ones the chain binds
  (`roundKeyHash`).
- **MPC data clients.** `bcfl_screen.mpc` in link mode accepts one connection per present slot per
  round, so each client connects on its own; the coordinator connects no data client.
- **C1 attacks** run in the attacker's own process: `sketchlie`, `commitlie`, `pairlie`,
  `badshare`, `badreveal`, `nullspace`. A client sent a changed global model (`wrong_model`)
  detects it itself and asks for the anchored one.
- **Models on the wire** travel as numpy arrays (`c2net.to_wire`; same bytes, so model hashes
  do not change). Torch's own pickling of tensors goes through shared memory and fails across
  these authenticated connections.
- **Memory.** Every training client is a process with its own torch, so a run needs about
  (clients × one torch process) plus the provers. On a small machine, `BCFL_C2_PAR=2` lets at
  most 2 agents prove at once (each still proves in its own process; only `c2_wall_s_per_round`
  grows), and `test.py --clients N` sets the number of clients.
- **Evaluation only.** With `--dump-screening` the agents also report the sketches and class
  inputs they fed the MPC, and the run writes them to its folder (same layout as before), so
  the linkage attacks can use them as the strongest baseline. No part of the protocol reads
  them.

**Tests.**

| test | checks | result |
|---|---|---|
| `test_c2_p1.py` | circuits | 53/53 |
| `test_c2_p2.py` | ledger | 54/54 |
| `test_c2_p3.py` | hardened round on slots, in-process, plaintext screening | 18/18 |
| `test_c2_p4.py` | 13 processes, MPC tag linking from shares, members' own verdicts and own checks of the MPC inputs, members' own keys, beacon and attestations, a cheating client, member, coordinator and withholding dealer, cost report, adversary-view dump and linkage attacks; R3: the server holds no update, sketch or client private key | 38/38 |
| `test_c2_r3.py` | 13 processes, every C1 client and server attack with the clients' C1 part in their own processes (one attack per round, 12 rounds) | 13/13 |
| `test_c2_s0.py` | committee upgrade Step 0, share complaints: A the ledger (who may complain and answer, when, closeRound waits); B 13 processes and the MPC, a client's wrong / missing share with and without an answer, a member's false complaint, a member that posts no check, a member that changes a good share | 24/24 |
| `test_c2_s1.py` | committee upgrade Step 1: A the ledger (stake, standby queue, vote-out needs 3 of 5, cuts, withdraw, no standby); B 15 processes and the MPC: a member that changes a share and a member that crashes are voted out and replaced by standbys, the MPC restarts with the new committee, the collusion history comes back from the members' backup shares, a changed backup share switches it off | 41/41 |

`test_c2_p4.py` (8 clients, 3 colluders, 10 rounds, one whitewash): the MPC's collusion flags equal
the plaintext rule on the true identities in every round; client 7's wrong tag (round 3) is caught;
member 2's changed share (round 9) voids the round, and the epoch update counts it as absent for
everyone. Mean MPC time 6 s per round (n = 8, k = 16, 2 cores). It replaces `test_c2_p3c.py`.

**Cost report.** The `_summary.csv` of an `--onchain` run has `proof_seconds` (sum of every
client's own proving time), `proof_s_mean_<circuit>` (mean time of one proof, as the client
measured it) and `c2_wall_s_per_round` (wall time C2 adds to a round: the clients' upload proofs
in parallel, the submissions, the verdict posts, and at epoch ends the updates and claims). The
clients prove in parallel; on one machine they share its cores, so a proof there is slower than on
a client's own device. Proving time per circuit on its own is measured by `test_c2_p1.py`.

C1 `test_phase1-5.py` all still pass: 28, 17, 28, 18 and 17 checks.

# Committee upgrade, Step 0: members check their own share (`chainfl/sharecheck.py`)

Before Step 0 a member checked a client's list of share commitments against the round-key hash on
chain, but not that its own share opens its own commitment. A client could send one member a wrong
share; the MPC then showed a mismatch for that member, and the round was void with the member
blamed. Now, before the round closes:

1. every member checks each upload's share and posts `postShareCheck(round, badNullifiers)` (once
   per round; an empty list when all is well);
2. a client named in a complaint answers with `answerShareComplaint`: that one share, its salt, the
   round keys and the commitments, sent through the relayer. One of n additive shares reveals
   nothing about the tag. Every reader checks the answer off chain (round-key hash, then the
   Poseidon opening), as with the beacon's group checks; junk answers are ignored;
3. `closeRound` waits until all members have checked (or `shareWindow` after the last upload, if
   one is down) and `shareWindow` after the last complaint (`closeAllowedAt`), so the server
   cannot close before a member can complain or a client can answer. `shareWindow` = 10 s in the
   process system (`anonprocs.SHARE_WINDOW`), 0 in the in-process tests;
4. a complaint with no valid answer at close drops the client's slot (verdict rejected); members
   and coordinator skip it in the share-mismatch check. With a valid answer the complaining member
   inputs the published share, so a mismatch inside the MPC afterwards can only be that member's.

Members also keep every share message they receive for a nullifier (anyone can send one) and use
one that matches the chain, and take a slot's signing key from the relayed slot keys (checked
against the round-key hash) when the client sent them nothing.

Gas (test_c2_s0.py): `postShareCheck` 67,085 mean (about 50k with no complaint), 5 per round;
`answerShareComplaint` 37,206.

# Committee upgrade, Step 1: stake, vote-out and standby (`RoundBoard.sol`, `chainfl/anonprocs.py`)

Every seated member deposits `memberStake` (1 ether here, `anonledger.MEMBER_STAKE`) and every
standby joins a queue with it (`joinStandby`). The server never decides a penalty:

| fault | how the other members see it | vote | cut |
|---|---|---|---|
| a member changed a share in the MPC | its share commitment in the MPC output differs from the one the client bound on chain (each member checks its own outputs) | reason 1 | the whole stake |
| a member crashed or missed a deadline | it posted no share check for the round (public on chain) | reason 2 | `offlineFee` (0.1 ether) |

`threshold` (3 of 5) `voteReplace` votes for the same (committee version, round, member, reason)
replace the member: the next standby takes its seat (same seat number: the same MPC party and
board author), `committeeVersion` goes up and the cut stays in the contract (`slashedTotal`). Two
members cannot remove an honest one. A removed member or a standby that leaves takes back what is
left (`withdrawStake`). Without a standby nobody can take the seat and the member stays.

The round with the fault is void (no retry: every client counts it as absent, no mask is used
twice). Every request from the coordinator to a member has a deadline (`BCFL_C2_DEADLINE`, 600 s);
a member that does not answer, or whose connection is gone, is down, and the round stops before
the MPC. After the seat change the standby process takes the seat (`take_seat`, checked against
the chain), every member and client pins the new keys (only for a committee version the chain has
reached), the clients send their shares to the new member, and the MPC restarts with the new five.

**Collusion-history backup** (`bcfl_screen.mpc` BK, on with `--standby` > 0). The check compares W
rounds and the last W-1 exist only inside the running MPC. After every round each member's party
inputs random masks with its shares; the MPC deals a Shamir sharing of the history (degree 2, party
q at point q + 1) and outputs share_q + mask_q, so only member q can take its share out. At a
restart each party inputs its share (a new member: zeros); the coordinator names 3 holders and a
4th to check them (a public choice; the coefficients are fixed in the program); the MPC rebuilds
the history from the 3, checks the 4th with a random linear combination (only that value is
revealed) and keeps it only if it agrees. With at most one wrong share among the 4, a wrong share
can switch the history off (it starts empty, judged again after W rounds) but never change it;
with fewer than 4 holders it starts empty. Shares are kept per round, so a removed member's old
share is one point of one round's polynomial (2 more are needed).

Gas (test_c2_s1.py): `voteReplace` 94,675 mean, 131,443 for the vote that changes the seat.
AnonLedger runtime size 21.5 kB (limit 24.6 kB).

# Phase 5: evaluation (`c2_eval.py`, `c2_linkage.py`, `summarize_c2.py`)

All runs: FashionMNIST, 10 clients (3 attackers), 30 rounds (6 epochs), the full system with C2
(`--onchain`, MPC screening, collusion check, Phase 4 processes). They run one at a time, and a
run that is already finished is skipped.

| block | runs | what |
|---|---|---|
| main | 24 | none / signflip / labelflip / backdoor × IID / non-IID × seeds 1-3, next to Phase 6's fedavg, median, krum and the non-anonymous full system |
| c2attack | 21 | non-IID × seeds 1-3: whitewash (labelflip, probation 3), Sybil (backdoor + 3 idle accounts), on-off (labelflip, period 5), sleeper (signflip after 10 rounds), backdoor without the collusion check, stealthy colluding backdoor (20% poisoned) with and without it |
| bench | – | each circuit proved 5 times, one at a time (`BCFL_BENCH=5 python test_c2_p1.py`) |

**Linkage attacks.** Every run writes its adversary view per round (`--c2-dump`). The view holds
what the chain and the MPC make public, the beacon's sketch seed, the shares that 2 colluding
members (t − 1) input, and the ground truth (client, account), which only the evaluation reads.
`c2_linkage.py` links each upload to the round before, using these views:

- **C1 (identities public):** the old system, where an upload carries its client's name.
- **Tier only.**
- **Chain + MPC:** tier, revealed decision bits and verdict, and a nearest-neighbour search over
  every revealed field element.
- **+ 2 colluding members:** adds their tag and ρ shares.
- **Plaintext screening:** the sketches mapped back to model space with each round's (h, s), and
  the class profiles, matched one-to-one inside the tier constraint. This is what the server would
  see if screening ran outside the MPC.

The baseline is a random guess. Reported per attack: accuracy and the anonymity set.

**Cost.** The cost tables give gas per operation, and proving time in two forms: alone (bench) and
in the runs, where all clients prove at once on one machine. They also give the C2 wall time per
round and the MPC time.

```
export BCFL_MPSPDZ=~/MP-SPDZ
python c2_eval.py --smoke
python c2_eval.py --list
python c2_eval.py
python summarize_c2.py
```

`test_c2_p4.py` (26/26; with `BCFL_P4_ROUNDS=25` 29/29, which adds the claims, the payouts after the claim window, and all rewards to the honest clients) now also checks the view dump, and runs the linkage attacks on its own
run. The tag, decision bits and verdict link ≈ 0.24 of uploads (random 0.13). The revealed field
values and the members' shares add nothing. Back-projected plaintext sketches would link 0.48.

**Proving alone** (cloud, 2 cores, 2 proofs each): join 0.6 s, upload 0.8 s, update 3.7 s, claim
1.7 s. In a run, the 10 clients prove at the same time on one machine: there an upload proof
takes ≈ 6 s and an update ≈ 28 s.

**Phase 6 chain block:** now `iid_none_fullmpc_onchain_s1` with `--screening mpc`, since C2
requires it. The old `iid_none_full_onchain_s1` files came from the removed ReputationLedger.
