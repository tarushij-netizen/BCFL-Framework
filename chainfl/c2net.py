"""
C2 Phase 4: the channels between the separate processes (coordinator, client agents, committee
member agents). Authenticated local connections (multiprocessing.connection with a per-run key),
one request -> one reply. What travels where is the point:

  coordinator <-> client agent   public upload entries and proofs to relay, the client's public
                                 one-round keys, its C1 board posts (R3), the global model; never
                                 the client's secret, states, tag, rho, private keys or update
  client agent -> member agent   that member's additive share of the client's tag and rho (and the
                                 public share commitments); never seen by the coordinator
  coordinator <-> member agent   C1 board posts to send from the member's own account, "input your
                                 shares for round r", "what did you observe", "post your verdicts"

The anonymous-channel assumption of the threat model (uploads, proofs and claims reach the server
and relayer without revealing where they come from) is not simulated here: the coordinator knows
which connection is which agent, and its code does not use that.
"""
import os
import secrets
import sys
import time
from multiprocessing.connection import Client, Listener

ENV_AUTH = "BCFL_C2_AUTH"


def authkey():
    k = os.environ.get(ENV_AUTH)
    if k is None:
        k = secrets.token_hex(16)
        os.environ[ENV_AUTH] = k
    return k.encode()


def listen(port):
    # a deep backlog: all agents connect at once at start-up (with the default of 1 a connection
    # can be dropped from the queue and its handshake then waits forever)
    return Listener(("127.0.0.1", int(port)), backlog=128, authkey=authkey())


def connect(port, timeout=60.0):
    deadline = time.time() + timeout
    while True:
        try:
            return Client(("127.0.0.1", int(port)), authkey=authkey())
        except (ConnectionRefusedError, OSError):
            if time.time() > deadline:
                raise
            time.sleep(0.2)


def to_wire(obj):
    """Torch tensors as numpy arrays (same dtype and bytes, so model hashes do not change): a
    tensor pickled by multiprocessing goes through torch's shared-memory reduction, which needs
    the sending process's resource sharer and fails across these authenticated connections."""
    torch = sys.modules.get("torch")
    if torch is None or not hasattr(torch, "Tensor"):
        return obj
    if isinstance(obj, torch.Tensor):
        return obj.detach().cpu().numpy()
    if isinstance(obj, dict):
        return type(obj)((k, to_wire(v)) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return type(obj)(to_wire(v) for v in obj)
    return obj


class AgentDown(Exception):
    """An agent did not answer by its deadline, or its process is gone (Step 1)."""

    def __init__(self, peer, why):
        super().__init__(f"{peer.role} agent {peer.index}: {why}")
        self.peer, self.why = peer, why


class Peer:
    """The coordinator's handle on one agent process: call(op, **args) -> reply. deadline (s):
    a reply that does not come by then raises AgentDown, and so does a closed connection; the
    peer is then marked down for good (a late reply would be out of step)."""

    def __init__(self, conn, role, index, hello, deadline=None):
        self.conn, self.role, self.index, self.hello = conn, role, index, hello
        self.deadline, self.down = deadline, None

    def send(self, op, **args):
        if self.down:
            raise AgentDown(self, self.down)
        try:
            self.conn.send(to_wire({"op": op, **args}))
        except (OSError, EOFError) as e:
            self.down = f"connection lost ({type(e).__name__})"
            raise AgentDown(self, self.down)

    def recv(self):
        if self.down:
            raise AgentDown(self, self.down)
        try:
            if self.deadline is not None and not self.conn.poll(self.deadline):
                self.down = f"no reply within {self.deadline:g} s"
                raise AgentDown(self, self.down)
            r = self.conn.recv()
        except (OSError, EOFError) as e:
            self.down = f"connection lost ({type(e).__name__})"
            raise AgentDown(self, self.down)
        if isinstance(r, dict) and r.get("error"):
            raise RuntimeError(f"{self.role} agent {self.index}: {r['error']}")
        return r

    def call(self, op, **args):
        self.send(op, **args)
        return self.recv()


def call_all(peers, op, limit=None, **args):
    """Same request to several agents at once (they work in parallel), replies in order.
    limit: at most this many outstanding at a time (default: env BCFL_C2_PAR, else all). Only
    for running every simulated device on one machine with little memory: each agent still does
    its own work in its own process, they just do not all prove at the same moment."""
    if limit is None and os.environ.get("BCFL_C2_PAR"):
        limit = int(os.environ["BCFL_C2_PAR"])
    peers = list(peers)
    if not limit or limit >= len(peers):
        for p in peers:
            p.send(op, **args)
        return [p.recv() for p in peers]
    out, nxt = [None] * len(peers), 0
    for i in range(min(limit, len(peers))):
        peers[i].send(op, **args)
    nxt = min(limit, len(peers))
    for i, p in enumerate(peers):
        out[i] = p.recv()
        if nxt < len(peers):
            peers[nxt].send(op, **args)
            nxt += 1
    return out


def call_alive(peers, op, **args):
    """Same request to several agents; an agent that is down (or goes down) gives None and is
    listed. Returns (replies, [indices of the peers that are down])."""
    peers = list(peers)
    sent = []
    for i, p in enumerate(peers):
        try:
            p.send(op, **args)
            sent.append(i)
        except AgentDown:
            pass
    out, down = [None] * len(peers), [i for i in range(len(peers)) if i not in sent]
    for i in sent:
        try:
            out[i] = peers[i].recv()
        except AgentDown:
            down.append(i)
    return out, sorted(down)
