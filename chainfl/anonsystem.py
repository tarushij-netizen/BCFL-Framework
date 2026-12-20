"""
C2 (hardened) in the training loop: AnonLedger, the clients' anonymous-reputation wallets, and the
per-round identities the hardened C1 round runs on. Replaces chainfl/incentive.py (ReputationLedger +
link escrow) when the run uses --onchain.

Per round r (Task.run):
  begin_round(r)   every active client makes fresh round keys -- an Ed25519 signing key and an X25519
                   box key -- and proves (upload circuit) that it holds this epoch's state, with
                   signal = keccak(roundKeyHash), roundKeyHash = keccak("bcfl-roundkeys" | r | sig pk |
                   box pk). The server submits the proofs on chain (submitUploads). The round's
                   participants are the recorded uploads, in slot order = sorted by nullifier, so
                   slot numbers mean nothing from one round to the next.
  C1 round         the hardened round runs on slots: registry, VSS boxes and signatures use the round
                   keys; the server sees tiers (eligibility and weight), never a reputation.
                   commit_uploads closes the round on chain (closeRound) before the beacon reveals.
  end_round(r, A)  the committee posts the round's verdict root (accepted = slots in A, every other
                   recorded upload rejected); at the end of an epoch every client updates its state
                   (update proof), then claims and payouts whose windows are open are made.

Who knows what: the simulation keeps the slot -> client map (`order`) only to train the right model and
to report results; nothing the server, the committee or the chain sees depends on it. Each AnonClient
is one client's own wallet; Phase 4 runs them as separate processes.
"""
import csv
import os

from eth_hash.auto import keccak

from chainfl import zkstate as Z
from chainfl.anonledger import (PARAMS, AnonClient, ChainView, close_round, connect, deploy, post_verdicts, send,
                                submit_uploads)
from secure.channel import KeyPair
from secure.groth16 import ProofError
from secure.signing import Identity

ROUND_KEY_DOMAIN = b"bcfl-roundkeys|"


def round_key_hash(rnd, sig_pk, box_pk, share_commits=()):
    """What a client's upload proof binds (as keccak(roundKeyHash) mod p): the round, its round
    signing and box public keys and (Phase 4) the commitments to the tag/rho shares it gives each
    committee member."""
    return keccak(ROUND_KEY_DOMAIN + int(rnd).to_bytes(8, "big") + bytes(sig_pk) + bytes(box_pk)
                  + b"".join(int(c).to_bytes(32, "big") for c in share_commits))


def tier_weights(params):
    """Aggregation weight of each upload tier: the middle of the tier's reputation interval
    (tier 0 is screened only; its weight just scales the sketch the screening divides back)."""
    s = Z.SCALE
    lo = [0, params["tauAgg"], params["thr1"], params["thr2"]]
    hi = [params["tauAgg"], params["thr1"], params["thr2"], s]
    return [(a + b) / 2 / s for a, b in zip(lo, hi)]


class RoundSlots:
    """One round's participants. Public: nullifiers, tiers, link commitments, signing and box public
    keys (bound on chain). Client-held: the key pairs, tags and rho (given to the C1 round and the MPC
    by the client itself). Simulation only: order[slot] = client index."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.order, self.nullifiers, self.tiers, self.links = [], [], [], []
        self.ids, self.boxes, self.tags, self.rhos = {}, {}, {}, {}
        self.share_commits = {}          # Phase 4: slot -> commitments to its tag/rho shares, per member
        self.void = None                 # Step 1: why the round cannot run (a member is down)

    @property
    def n(self):
        return len(self.order)

    def slot_of(self, client):
        return self.order.index(client)


class AnonSystem:
    def __init__(self, n_clients, malicious=(), epoch_len=Z.E, out_prefix="results/run_onchain", sybil=0,
                 rep_init=0.75, rep_tau=0.6, probation=0, reward_tau=0.9, fund_per_epoch=10 ** 18,
                 committee_size=5, threshold=3, beta=0.7, penalty=0.5):
        if epoch_len != Z.E:
            raise ValueError(f"--epoch-len must be {Z.E}: the circuits are compiled for E = {Z.E}")
        if abs(beta - Z.BN / Z.BD) > 1e-9 or abs(penalty - Z.PN / Z.PD) > 1e-9:
            raise ValueError(f"the circuits use beta {Z.BN}/{Z.BD} and penalty {Z.PN}/{Z.PD}; "
                             f"got --rep-beta {beta}, --rep-penalty {penalty}")
        self.proj = connect()
        from brownie import accounts
        self.n = n_clients
        self.malicious = set(malicious)
        self.out_prefix = out_prefix
        self.fund_per_epoch = fund_per_epoch
        self.server, self.relayer = accounts[0], accounts[1]
        self.committee = [accounts.add() for _ in range(committee_size)]
        for a in self.committee:
            self.server.transfer(a, "10 ether", silent=True)
        sc = Z.SCALE
        self.params = dict(PARAMS, initRep=int(round(rep_init * sc)), tauAgg=int(round(rep_tau * sc)),
                           probation=int(probation), rewardTau=int(round(reward_tau * sc)))
        self.params["thr1"] = max(self.params["thr1"], self.params["tauAgg"])
        self.params["thr2"] = max(self.params["thr2"], self.params["thr1"])
        self.params["rt1"] = max(self.params["rt1"], self.params["rewardTau"])
        self.params["rt2"] = max(self.params["rt2"], self.params["rt1"])
        self.ledger = deploy(self.server, self.committee, threshold, self.params)
        self.view = ChainView(self.ledger)
        self.tier_w = tier_weights(self.params)
        self.gas = {}
        self.events = []
        # wallets: one per client, replaced on whitewashing; every wallet ever used, for the results
        self.wallets = [None] * n_clients
        self.owner = []                        # (client index or "sybil", AnonClient)
        self.paid_to = {}                      # payout address -> client index or "sybil"
        self.claims = {}                       # (epoch, claimNullifier) -> client index or "sybil"
        self.rejoins = {}
        self.proof_seconds = 0.0
        for c in range(n_clients):
            self._new_wallet(c)
        self.sybils = [self._new_wallet("sybil") for _ in range(sybil)]

    # ------------------------------------------------------------------ bookkeeping
    def _gas(self, label, tx):
        self.gas.setdefault(label, []).append(int(tx.gas_used))
        return tx

    def _new_wallet(self, who):
        from brownie import accounts
        reg = accounts.add()
        self.server.transfer(reg, self.params["stake"] + 10 ** 17, silent=True)
        w = AnonClient(self.ledger, self.view)
        self._gas("register", w.register(reg))
        self._gas("join", w.join(self.relayer))
        self.proof_seconds += w.last_prove_ms / 1000
        self.owner.append((who, w))
        if who != "sybil":
            self.wallets[who] = w
        return w

    def rep_of(self, c):
        """What client c knows of its own reputation (its latest state)."""
        w = self.wallets[c]
        return w.w.states[max(w.w.states)]["rep"] / Z.SCALE

    def rejoin(self, c):
        """Whitewashing: client c abandons its account (and stake) and registers a fresh one; the
        circuits put the new account on probation (tier 0) for `probation` rounds."""
        self.rejoins[c] = self.rejoins.get(c, 0) + 1
        self._new_wallet(c)

    # ------------------------------------------------------------------ ChainBoard interface
    def share_faulted(self, rnd, nullifiers):
        """Step 0: the slots (positions in `nullifiers`) whose client left a member's share
        complaint unanswered when the round closed (chainfl/sharecheck.py)."""
        from chainfl import sharecheck as SC
        self.view.sync()
        faulted, _ = SC.resolve(self.view, rnd, SC.committee_addresses(self.ledger))
        return {s for s, n in enumerate(nullifiers) if n in faulted}

    def record_commitments(self, rnd, hashes):
        """C1 commit_uploads: the round's uploads are fixed -> close the round on chain."""
        self._gas("closeRound", close_round(self.ledger, self.server, rnd))

    # ------------------------------------------------------------------ rounds
    def begin_round(self, rnd):
        if rnd % Z.E == 0:
            self._gas("fund", send(self.ledger.fund, rnd // Z.E, sender=self.server, value=self.fund_per_epoch))
        slots = RoundSlots(rnd)
        entries, rows = [], []
        for c, w in enumerate(self.wallets):
            if not w.can_upload(rnd):
                continue
            ident, box = Identity(), KeyPair()
            kh = round_key_hash(rnd, ident.pk, box.pk)
            entry, rho = w.upload_entry(rnd, kh)
            self.proof_seconds += w.last_prove_ms / 1000
            entries.append(entry)
            rows.append((entry[4], c, entry[7], entry[6], ident, box, Z.collusion_tag(w.w.sk), rho, kh))
        g = submit_uploads(self.ledger, self.server, rnd, entries)
        self.gas.setdefault("submitUploads (per upload)", []).append(g // max(1, len(entries)))
        self.view.sync()
        for s, (nul, c, tier, link, ident, box, tag, rho, kh) in enumerate(sorted(rows, key=lambda x: x[0])):
            # every reader checks the slot's keys against what the chain recorded for its nullifier
            if bytes(self.view.upload_info[(rnd, nul)]["uploadHash"]) != kh:
                raise RuntimeError(f"round {rnd}: slot {s}'s round keys differ from the chain")
            slots.order.append(c)
            slots.nullifiers.append(nul)
            slots.tiers.append(tier)
            slots.links.append(link)
            slots.ids[s], slots.boxes[s] = ident, box
            slots.tags[s], slots.rhos[s] = tag, rho
        return slots

    def weights(self, slots):
        return [self.tier_w[t] for t in slots.tiers]

    def end_round(self, rnd, slots, accepted_slots):
        """Committee: the verdict root of round rnd (accepted -> 1, every other recorded upload -> 2).
        Then, at an epoch end: updates, claims, payouts."""
        if not self.ledger.roundClosed(rnd):            # stopped before its uploads were fixed
            self._gas("closeRound", close_round(self.ledger, self.server, rnd))
        if accepted_slots is None:                      # stopped round: void, nobody's reputation moves
            verdicts = None
        else:
            acc = set(accepted_slots)
            verdicts = {slots.nullifiers[s]: (Z.ACCEPTED if s in acc else Z.REJECTED) for s in range(slots.n)}
        for m in self.committee:
            if self.ledger.verdictFinal(rnd):
                break
            self._gas("postVerdictRoot", post_verdicts(self.ledger, self.view, m, rnd, verdicts))
        if not self.ledger.verdictFinal(rnd):
            raise RuntimeError(f"round {rnd}: committee did not finalise the verdict root")
        if (rnd + 1) % Z.E == 0:
            self._end_epoch(rnd // Z.E)

    def _end_epoch(self, ep):
        live = [w for who, w in self.owner if ep in w.w.states and ep + 1 not in w.w.states
                and (who == "sybil" or self.wallets[who] is w)]
        for w in live:
            self._gas("update", w.update(ep, self.relayer))
            self.proof_seconds += w.last_prove_ms / 1000
        now = ep + 1
        e = now - Z.V                                        # claim window opens for epoch e
        if e >= 0:
            from brownie import accounts
            for who, w in self.owner:
                if not all(e + 1 + k in w.w.states for k in range(Z.V)):
                    continue
                dest = accounts.add()
                try:
                    tx, cn = w.claim(e, dest, self.relayer)
                except ProofError:
                    continue                                 # not vested / no work: nothing to claim
                self.proof_seconds += w.last_prove_ms / 1000
                self._gas("claim", tx)
                self.claims[(e, cn)] = who
                self.paid_to[str(dest)] = who
        e2 = now - Z.V - self.params["claimWindow"]          # payouts of epoch e2 are open
        if e2 >= 0:
            for (e_, cn), who in self.claims.items():
                if e_ == e2:
                    self._gas("withdraw", send(self.ledger.withdraw, e2, cn, sender=self.relayer))

    # ------------------------------------------------------------------ results
    def rewards(self):
        """wei paid so far, per client index (and 'sybil')."""
        from brownie import web3
        out = {}
        logs = self.ledger.events.get_sequence(0, web3.eth.block_number, "Withdrawn")
        for ev in logs:
            who = self.paid_to.get(str(ev.args.recipient))
            out[who] = out.get(who, 0) + int(ev.args.amount)
        return out

    def finish(self, extra=None):
        rw = self.rewards()
        total = sum(rw.values()) or 1
        att = sum(v for k, v in rw.items() if k in self.malicious or k == "sybil")
        rows = []
        for c in range(self.n):
            rows.append([c, "attacker" if c in self.malicious else "honest",
                         1 + self.rejoins.get(c, 0), rw.get(c, 0) / 1e18, round(self.rep_of(c), 4)])
        os.makedirs(os.path.dirname(self.out_prefix) or ".", exist_ok=True)
        with open(self.out_prefix + "_rewards.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["client", "role", "accounts", "reward_eth", "final_rep"])
            w.writerows(rows)
            if self.sybils:
                w.writerow(["sybil", "attacker", len(self.sybils), rw.get("sybil", 0) / 1e18, ""])
        with open(self.out_prefix + "_gas.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["operation", "calls", "mean_gas", "max_gas"])
            for op, gs in self.gas.items():
                w.writerow([op, len(gs), int(sum(gs) / len(gs)), max(gs)])
        stake = self.params["stake"]
        summary = {
            "honest_reward_share": round(1 - att / total, 4) if rw else 0.0,
            "attacker_reward_share": round(att / total, 4) if rw else 0.0,
            "attacker_reward_eth": att / 1e18,
            "sybil_accounts": len(self.sybils),
            "sybil_reward_share": round(rw.get("sybil", 0) / total, 4) if rw else 0.0,
            "attacker_new_identities": sum(self.rejoins.get(c, 0) for c in self.malicious),
            "attacker_stake_eth": stake * (len(self.malicious) + sum(self.rejoins.values()) + len(self.sybils)) / 1e18,
            "epochs": int(self.ledger.currentEpoch()),
            "proof_seconds": round(self.proof_seconds, 1),
        }
        summary.update(extra or {})
        with open(self.out_prefix + "_summary.csv", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(list(summary))
            w.writerow(list(summary.values()))
        print("[C2] " + ", ".join(f"{k} {v}" for k, v in summary.items()))
        return summary
