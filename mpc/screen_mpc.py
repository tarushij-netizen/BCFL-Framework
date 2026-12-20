"""C1 Phase 2: run the screening rule as an MPC among the committee (MP-SPDZ).

The committee members are the MPC parties (malicious-shamir-party.x: honest-majority Shamir,
malicious security, threshold t = (n-1)//2 corrupted). The FL clients and the aggregator server
are MP-SPDZ *external clients*:
  - each FL client secret-shares its integer sketch (K values) and class profile (C values),
    using the client protocol of MP-SPDZ (the parties hand it shares of random values with
    a consistency check; the client sends its input masked by them);
  - the server (coordinator) sends the public per-round data (reputation weights, which clients
    have been around long enough for the collusion check) and receives only the verdict bits,
    then, after the reputation rule, the sum of the accepted sketches for the Phase 1 sum check.

The MPC program is mpc/bcfl_screen.mpc. Locally all parties run on this machine (one process
each); in a deployment each committee member runs its own party on its own host.

Set BCFL_MPSPDZ to the MP-SPDZ folder (with malicious-shamir-party.x built or copied there).
"""
import atexit
import importlib.util
import os
import shutil
import subprocess
import sys
import time
from contextlib import contextmanager

import numpy as np

FRAC_BITS = 24
_HERE = os.path.dirname(os.path.abspath(__file__))
# C2 (link=True): the MPC computes Poseidon over the BN254 scalar field, so it runs in that field
BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617


@contextmanager
def _cwd(path):
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def _load_client_lib(root):
    """MP-SPDZ's ExternalIO/client.py, loaded under its own name (this repo has a `client` package)."""
    if "mpspdz_client" in sys.modules:
        return sys.modules["mpspdz_client"]
    ext = os.path.join(root, "ExternalIO")
    for name, fname in (("domains", "domains.py"), ("mpspdz_client", "client.py")):
        spec = importlib.util.spec_from_file_location(name, os.path.join(ext, fname))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    return sys.modules["mpspdz_client"]


def connect_slot(lib, root, parties, port, slot):
    """C2: a data-client connection to the MPC as `slot`, for one round only. The MPC accepts
    every slot of the round before it reads any input, so connect first, then send."""
    with _cwd(root):
        return lib.Client(["localhost"] * parties, port, slot)


def send_and_close(cl, vals):
    cl.send_private_inputs([int(v) for v in vals])
    for sock in cl.sockets:
        try:
            sock.close()
        except OSError:
            pass


def parse_begin(out, n, k, c, zk, link, parties, p):
    """The MPC's first outputs (as every observer receives them): with zk {"coef": K+C ints,
    "V1": [n], "V2": [n], "in_range": [n]} (mod p); with link also the tag hashes "link" [n] and
    every party's share commitments "cm" [parties][n]. Used by the coordinator and (C2) by each
    committee member on its own observer output."""
    nzk = (k + c + 3 * n) if zk else 0
    res = {}
    if zk:
        coef = [int(v) % p for v in out[:k + c]]
        rest = out[k + c:nzk]
        res = {"coef": coef, "V1": [int(rest[3 * i]) % p for i in range(n)],
               "V2": [int(rest[3 * i + 1]) % p for i in range(n)],
               "in_range": [int(rest[3 * i + 2]) % p == 1 for i in range(n)]}
    if link:
        res["link"] = [int(v) % p for v in out[nzk:nzk + n]]
        res["cm"] = [[int(v) % p for v in out[nzk + n * (1 + q):nzk + n * (2 + q)]] for q in range(parties)]
    return res


class MPCScreening:
    def __init__(self, n, k, c, window, sim, mag, class_mad, coll_thr, group,
                 parties=5, root=None, port=None, party_port=None, binary="malicious-shamir-party.x",
                 log_dir=None, observers=0, zk=False, link=False, rule="pairs", sxf=False, backup=False):
        """observers (Phase 4): number of committee observer clients that receive the same
        authenticated outputs as the coordinator (normally one per committee member).
        link (C2): the inputs are anonymous slots and the collusion check links rounds by each
        client's secret tag inside the MPC (BN254 field). The tags never pass through here: each
        client shares tag and rho among the committee members, and every member runs its own MPC
        party (party_command) and inputs its shares, and is an observer client itself. This side
        then only starts after the members' parties are up (start waits for them), and two
        callbacks reach the members: feed(round) before each MPC round (the members input their
        shares) and observe(stage, count) after each output (what every member received)."""
        self.n, self.k, self.c, self.window = n, k, c, window
        self.parties = parties
        self.root = os.path.abspath(root or os.environ.get("BCFL_MPSPDZ", ""))
        if not os.path.isfile(os.path.join(self.root, binary)):
            raise FileNotFoundError(f"{binary} not found in {self.root!r}: set BCFL_MPSPDZ to the MP-SPDZ folder")
        # party-to-party ports: not MP-SPDZ's default 5000, which macOS uses for AirPlay Receiver
        self.port = int(port or 14000)        # must match PORT in bcfl_screen.mpc
        self.party_port = int(party_port or os.environ.get("BCFL_MPC_PARTY_PORT", 16000))
        self.binary = binary
        self.args = [str(n), str(k), str(c), str(window), repr(float(sim)), repr(float(mag)),
                     repr(float(class_mad)), repr(float(coll_thr)), str(int(group)), str(int(observers)),
                     str(int(bool(zk))), str(int(bool(link)))] + ([str(parties)] if link else [])
        if rule not in ("pairs", "group"):
            raise ValueError(f"rule must be 'pairs' or 'group', got {rule!r}")
        backup = bool(backup) and bool(link) and window > 1
        if rule == "group" or sxf or backup:   # the defaults keep the old program name (and its schedule)
            self.args += ([] if link else ["0"]) + ["1" if rule == "group" else "0"]
        if sxf or backup:
            self.args += ["1" if sxf else "0"]
        if backup:
            self.args += ["1"]
        # Step 1 (BK): the collusion history's backup share size per member
        self.backup = backup
        self.hb = (window - 1) * (2 * n + n * n) if backup else 0
        self.last_restored = None
        self.zk = bool(zk)
        self.link = bool(link)
        self.external = bool(link)       # parties and observers run in the committee members' processes
        self.feed = None                 # link: callable(round) -> members input their shares
        self.closed_early = set()        # rounds the coordinator closed in the MPC before screening
        self.observe = None              # link: callable(stage, count) -> [what each member received]
        self.client_input = None         # link, R3: callable(round, present) -> the slots' processes input
        self.current_round = None
        self.stage = None           # None | "begun" (waiting for pub2) | "decided" (waiting for the accepted set)
        self.observers = int(observers)
        self.last_observed = []     # what each observer received in the last decide / sum_accepted
        self.prog = "-".join(["bcfl_screen"] + self.args)
        self.log_dir = log_dir or os.path.join(self.root, "logs-bcfl")
        self.procs, self.clients, self.coord, self.obs = [], [], None, []
        self.rounds = 0
        self.last_seconds = 0.0
        self.total_seconds = 0.0

    # ----- setup
    def _compile(self):
        src = os.path.join(_HERE, "bcfl_screen.mpc")
        dst = os.path.join(self.root, "Programs", "Source", "bcfl_screen.mpc")
        if not os.path.exists(dst) or open(src).read() != open(dst).read():
            shutil.copy(src, dst)
        consts = os.path.join(os.path.dirname(_HERE), "secure", "poseidon_constants.json")
        cdst = os.path.join(self.root, "Programs", "Source", "bcfl_poseidon.json")
        if not os.path.exists(cdst) or open(consts).read() != open(cdst).read():
            shutil.copy(consts, cdst)
        sch = os.path.join(self.root, "Programs", "Schedules", self.prog + ".sch")
        if not os.path.exists(sch) or os.path.getmtime(sch) < os.path.getmtime(dst):
            field = "254" if self.link else "128"
            subprocess.run([sys.executable, "compile.py", "-M", "-F", field, "bcfl_screen"] + self.args,
                           cwd=self.root, check=True, stdout=subprocess.DEVNULL)

    def _certs(self):
        """TLS certificates for the parties (P*) and the external clients (C*).

        Made here rather than with MP-SPDZ's setup scripts: those put the name only in the
        subject CN, and newer OpenSSL/Boost builds (e.g. Homebrew OpenSSL 4 on macOS) check the
        peer name against subjectAltName only, so every handshake fails. Each certificate here
        carries its name as a DNS subjectAltName too. Regenerated once (marker file) and whenever
        one is missing."""
        pd = os.path.join(self.root, "Player-Data")
        os.makedirs(pd, exist_ok=True)
        names = [f"P{i}" for i in range(self.parties)] + [f"C{i}" for i in range(self.n + 1 + self.observers)]
        marker = os.path.join(pd, ".bcfl-certs-san")
        if os.path.exists(marker) and all(os.path.exists(os.path.join(pd, f"{x}.pem")) for x in names):
            return
        openssl = shutil.which("openssl")
        if openssl is None:
            raise FileNotFoundError("openssl command not found (needed to make the MPC certificates)")
        for x in names:
            subprocess.run([openssl, "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "365",
                            "-out", os.path.join(pd, f"{x}.pem"), "-keyout", os.path.join(pd, f"{x}.key"),
                            "-subj", f"/CN={x}", "-addext", f"subjectAltName=DNS:{x}"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for f in os.listdir(pd):                # old hash links of the replaced certificates
            if f.endswith(".0") and os.path.islink(os.path.join(pd, f)):
                os.remove(os.path.join(pd, f))
        subprocess.run([openssl, "rehash", pd], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open(marker, "w").write("certificates with subjectAltName, made by mpc/screen_mpc.py\n")

    def party_command(self, p):
        """(argv, cwd) of MPC party p, for the committee member that runs it (link mode): party
        inputs (the member's tag and rho shares) are read from its stdin (-I)."""
        return ([f"./{self.binary}", "-N", str(self.parties), "-p", str(p), "-pn", str(self.party_port),
                 "-h", "localhost", "-I", "-P", str(BN254_R), self.prog], self.root)

    def prepare(self):
        """Compile and make the certificates (link mode: before the members start their parties)."""
        self._compile()
        self._certs()
        return self

    def start(self):
        self._compile()
        self._certs()
        lib = _load_client_lib(self.root)
        if self.external:
            self._wait_for_parties()
            hosts = ["localhost"] * self.parties
            with _cwd(self.root):
                self.clients = []                   # C2: data clients connect per round (begin)
                self.coord = lib.Client(hosts, self.port, self.n)
            self._lib = lib
            atexit.register(self.stop)
            return self
        for p in range(self.parties):
            os.makedirs(self.log_dir, exist_ok=True)
            out = open(os.path.join(self.log_dir, f"party{p}.log"), "w")
            self.procs.append(subprocess.Popen(
                [f"./{self.binary}", "-N", str(self.parties), "-p", str(p), "-pn", str(self.party_port),
                 "-h", "localhost"] + (["-P", str(BN254_R)] if self.link else []) + [self.prog],
                cwd=self.root, stdout=out, stderr=subprocess.STDOUT))
        self._wait_for_parties()
        hosts = ["localhost"] * self.parties
        with _cwd(self.root):
            self.clients = [lib.Client(hosts, self.port, i) for i in range(self.n)]
            self.coord = lib.Client(hosts, self.port, self.n)
            self.obs = [lib.Client(hosts, self.port, self.n + 1 + o) for o in range(self.observers)]
        self._lib = lib
        atexit.register(self.stop)
        return self

    def _ports_listening(self):
        """True when every party listens on its client port. Checked without connecting: a probe
        connection would be taken by the party as a client."""
        ports = [self.port + p for p in range(self.parties)]
        for cmd in (["lsof", "-nP", f"-iTCP:{ports[0]}-{ports[-1]}", "-sTCP:LISTEN"], ["ss", "-ltnH"]):
            if shutil.which(cmd[0]) is None:
                continue
            out = subprocess.run(cmd, capture_output=True, text=True).stdout
            return all(f":{p}" in out for p in ports)
        return None

    def _wait_for_parties(self, timeout=180.0):
        deadline = time.time() + timeout
        while self.external:                    # the members' parties: wait for their ports
            if self._ports_listening() is not False:
                if self._ports_listening() is None:
                    time.sleep(5.0)
                return
            if time.time() > deadline:
                raise RuntimeError(f"the committee's MPC parties did not open ports {self.port}.."
                                   f"{self.port + self.parties - 1} within {timeout:.0f}s")
            time.sleep(0.5)
        while True:
            dead = [p for p, proc in enumerate(self.procs) if proc.poll() is not None]
            if dead:
                code = self.procs[dead[0]].returncode
                log = os.path.join(self.log_dir, f"party{dead[0]}.log")
                self.stop()
                tail = open(log).read()[-2000:] if os.path.exists(log) else ""
                raise RuntimeError(f"MPC party {dead[0]} exited with code {code}; log {log}:\n{tail}")
            ready = self._ports_listening()
            if ready is None:                   # no lsof/ss: give the parties a fixed head start
                time.sleep(5.0)
                return
            if ready:
                return
            if time.time() > deadline:
                self.stop()
                raise RuntimeError(f"MPC parties did not open ports {self.port}..{self.port + self.parties - 1} "
                                   f"within {timeout:.0f}s; see the logs in {self.log_dir}")
            time.sleep(0.5)

    def _send_public(self, values):
        for sock in self.coord.sockets:
            os_ = self._lib.octetStream()
            for v in values:
                os_.store(int(v))
            os_.Send(sock)

    # ----- one round
    @property
    def prime(self):
        return int(self.coord.domain.modulus)

    def begin(self, sketches_int, q_int, weights, present=None, mus=None):
        """Inputs of one round. sketches_int: n x k signed ints (24 fractional bits); q_int: n x c
        squared class-row norms (48 fractional bits); weights: public reputation weights (or None);
        present: clients in this round's qualified set; mus: n x 2 masks (Phase 5, zk=True).
        With zk, returns what the MPC drew and computed for the binding: {"coef": K+C ints,
        "V1": [n], "V2": [n], "in_range": [n]} (V mod p), as the coordinator received it; with
        link also "link": [n] values h = Poseidon(8, tag, rho) and "cm": [parties][n] share
        commitments; each observer's copy is in self.last_observed_zk."""
        self._t0 = time.perf_counter()
        n = self.n
        self._present = [True] * n if present is None else [bool(p) for p in present]
        if sum(self._present) == 0:
            raise ValueError("no client present")
        w = [1.0] * n if weights is None else [max(float(x), 1e-12) for x in weights]
        winv = [int(round((1 << FRAC_BITS) / x)) for x in w]
        self._send_public([1] + winv + [int(p) for p in self._present])
        if self.link:
            self.feed(self.current_round)       # every member's party inputs its tag/rho shares
        if self.link and self.client_input is not None:
            # C2 Phase 4 (R3): each slot's own client process connects and inputs its sketch
            self.client_input(self.current_round, list(self._present))
        else:
            conns = {}
            if self.link:                           # fresh connections for this round's slots
                for i in range(n):
                    if self._present[i]:
                        conns[i] = connect_slot(self._lib, self.root, self.parties, self.port, i)
            for i in range(n):
                if not self._present[i]:
                    continue
                vals = [int(x) for x in sketches_int[i]]
                if self.c:
                    vals += [int(x) for x in q_int[i]]
                if self.zk:
                    vals += [int(m) for m in mus[i]]
                if self.link:
                    send_and_close(conns[i], vals)
                else:
                    self.clients[i].send_private_inputs(vals)
        self.stage = "begun"
        if not self.zk and not self.link:
            return None
        nzk = (self.k + self.c + 3 * n) if self.zk else 0
        cnt = nzk + ((1 + self.parties) * n if self.link else 0)
        p = self.prime

        def parse(out):
            return parse_begin(out, n, self.k, self.c, self.zk, self.link, self.parties, p)
        self.last_begin_count = cnt
        res = parse(self.coord.receive_outputs(cnt))
        if self.external:
            self.last_observed_zk = [parse(o) for o in self.observe("begin", cnt)]
        else:
            self.last_observed_zk = [parse(o.receive_outputs(cnt)) for o in self.obs]
        return res

    def finish(self, judged, coll_active, valid=None):
        """Screening over the present clients whose proofs verified (valid). Returns three 0/1
        lists (entries of clients not screened are meaningless)."""
        n = self.n
        valid = [True] * n if valid is None else [bool(v) for v in valid]
        live = [p and v for p, v in zip(self._present, valid)]
        m = max(sum(live), 1)
        lo, hi = (m - 1) // 2, m // 2
        self._send_public([int(coll_active), lo, hi] + [int(bool(j) and l) for j, l in zip(judged, live)]
                          + [int(v) for v in valid])
        cnt = (4 if self.link else 3) * n
        out = self.coord.receive_outputs(cnt)
        if self.external:
            self.last_observed = self.observe("decide", cnt)
        else:
            self.last_observed = [o.receive_outputs(cnt) for o in self.obs]
        self.last_present = out[3 * n:] if self.link else None
        self.stage = "decided"
        self.pending = True             # the program now waits for the accepted set
        return out[:n], out[n:2 * n], out[2 * n:]

    def decide(self, sketches_int, q_int, weights, judged, coll_active, present=None, mus=None):
        self.begin(sketches_int, q_int, weights, present, mus)
        return self.finish(judged, coll_active)

    def finish_round(self):
        """If a round was stopped part way, close it in the MPC (nobody accepted)."""
        if self.stage == "begun":
            self.finish([False] * self.n, False, [False] * self.n)
            self.closed_early.add(getattr(self, "current_round", None))   # its outputs are no verdicts
        if getattr(self, "pending", False):
            self.sum_accepted([])

    def sum_accepted(self, accepted):
        self.pending = False
        self.stage = None
        acc = set(accepted)
        self._send_public([1 if i in acc else 0 for i in range(self.n)])
        total = np.array(self.coord.receive_outputs(self.k), dtype=np.int64)
        if self.external:
            self.last_observed_total = [np.array(o, dtype=np.int64) for o in self.observe("total", self.k)]
        else:
            self.last_observed_total = [np.array(o.receive_outputs(self.k), dtype=np.int64) for o in self.obs]
        if self.backup:                 # each member takes its own masked share of the history
            self.coord.receive_outputs(self.parties * self.hb)
            self.observe("backup", self.parties * self.hb)
        self.last_seconds = time.perf_counter() - self._t0
        self.total_seconds += self.last_seconds
        self.rounds += 1
        return total

    @staticmethod
    def backup_combos(parties):
        """k = 1.. of the start-up restore: (holders, check holder), as bcfl_screen.mpc lists them."""
        import itertools
        deg = parties // 2
        return [(S, D) for S in itertools.combinations(range(parties), deg + 1) for D in range(parties) if D not in S]

    def restore(self, holders):
        """BK, at start-up: holders = parties (0-based) that input a share of the same backup.
        Picks the combination of the first deg+1 of them checked by the next one (k = 0: start
        empty) and returns whether the MPC kept the rebuilt history."""
        k = 0
        hs = sorted(holders)
        deg = self.parties // 2
        if len(hs) >= deg + 2:
            k = self.backup_combos(self.parties).index((tuple(hs[:deg + 1]), hs[deg + 1])) + 1
        self._send_public([k])
        ok = int(self.coord.receive_outputs(1)[0])
        self.observe("restore", 1)
        self.last_restored = (k, bool(ok))
        return bool(ok)

    def restart_base(self):
        """Step 1: before the MPC starts again with a new committee (after stop()): fresh party
        ports, no round in progress. The program starts over, so the collusion history inside
        it is empty (it is judged again once W rounds of tags have passed)."""
        self.party_port += 50
        self.stage, self.pending, self.current_round = None, False, None
        self.restarts = getattr(self, "restarts", 0) + 1
        return self

    def stop(self):
        if self.coord is not None:
            try:
                self._send_public([0] + [0] * (2 * self.n))
            except OSError:
                pass
        for p in self.procs:
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
        for cl in self.clients + ([self.coord] if self.coord else []) + list(getattr(self, "obs", [])):
            for s in cl.sockets:
                s.close()
        self.procs, self.clients, self.coord, self.obs = [], [], None, []
