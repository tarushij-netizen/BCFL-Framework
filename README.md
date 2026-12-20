# VeryFL: A Federated Learning Framework Embedded with Blockchain
<div align="center">

![VeryFL](./img_src/VeryFL1126.png)
![OS](https://img.shields.io/badge/OS-Linux-orange)
[![python](https://img.shields.io/badge/-Python_3.7_%7C_3.8_%7C_3.9-blue?logo=python&logoColor=white)](https://github.com/pre-commit/pre-commit)
![Solidity](https://img.shields.io/badge/Solidity_0.8.21-%23363636.svg?logo=solidity&logoColor=white)
![PyTorch](https://img.shields.io/badge/PyTorch_1.13-%23EE4C2C.svg?logo=PyTorch&logoColor=white)

</div>

## Introduction
VeryFL is a simple federated learning framework embedded with blockchain (Etherenum). Federated Learning side uses PyTorch while blockchain-side use Solidity deployed on Ethereum to implement on-chain mechanism.
The main propose of VeryFL is to provide the blockchain-based FL algorithm with a real execution environment. However you can use VeryFL for:
 
 - Understanding basic workflow of the federated learning.
 - Verifying centralized federated learning algorithm.  
 - Verifying blockchain-based federated learning algorithm running on real Ethereum environment.

## Dependence

Ethereum Environment 
- [Nodejs](https://nodejs.org/en)

Node.js >= 16.0.0 and npm >= 7.10.0
- Ganache
```
npm install ganache --global
```
Python Environment
- Anaconda 

1. Python: 3.6 ~ 3.9

2. PyTorch: 1.13
- Brownie
```
pip install eth-brownie
```
## Basic Function 
### Execute federated learning experiment.
VeryFL can simulate the federated learning experiment with both centralized/de-centralized paradigm. VeryFL contains many image classification datasets and classic federated learning algorithms.

### On-chain Mechanism implemented with Solidity.
One of the main propose of VeryFL is to provide experiment environment for blockchain-based federated learning. With the embedded Ethereum network, on-chain mechanism can be implemented in Solidity and can be deployed in VeryFL.

### Model copyright protection and transaction .
By inject watermark into model through model watermarking technology, VeryFL implement a demo framework which can protect model copyright and execute model transaction by managing watermark on the blockchain.(Detail of this function can refer to our article below [2])

## Code Structure and Usage

### Quick Start
```
python test.py --benchmark FashionMNIST
```

```
#test.py
import argparse
from task import Task
import config.benchmark

if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('--benchmark', type=str, default="FashionMNIST", help="Running Benchmark(See ./config/benchmark.py)")
    args = parser.parse_args()
    benchmark = config.benchmark.get_benchmark(args.benchmark)
    global_args, train_args, algorithm = benchmark.get_args()
    classification_task = Task(global_args=global_args, train_args=train_args, algorithm=algorithm)
    classification_task.run()

```


### Customize Task Parameter
In ./config/benchmark.py, each Benchmark contains three parts
1. global_args: global FL parameters like client number, dataset, model.
2. train_args: training parameters like learning rate, weight decay.
3. Algorithm: federated learning algorithm (Aggregator, Client, Trainer)

### Add New FL Algorithm
1. Client side algoritm need to implement Trainer (./client/trainer) 
2. Server side algorithm need to implement aggregator (./server/aggregation_alg)

### Add New On-chain Mechanism
1. Implement algorim with Solidity (./chainEnv/contracts)
2. Deploy smart contract when network start (./chainfl/interact)
3. Wrap the function call with Brownie SDK in class chainProxy (./chainfl/interact)
4. Interact with blockchain when training through chainProxy.

### C1 Phase 2: screening as a committee MPC (MP-SPDZ)
With `--secagg hardened --screening mpc`, the screening rule (cosine to the median sketch, norm
ratio, class-profile check, collusion check) runs as an MPC among the 5 committee members
(`mpc/bcfl_screen.mpc`, MP-SPDZ `malicious-shamir-party.x`: honest-majority Shamir, malicious
security). Clients secret-share their sketch and class profile to the committee; the server learns
only the verdict bits and the sum of the accepted sketches (for the sum check).
`--screening mpc-check` runs both the MPC and the plaintext rule and reports any difference.

Setup (macOS: build from source):
```
git clone --branch v0.4.4 --depth 1 https://github.com/data61/MP-SPDZ.git ~/MP-SPDZ
cd ~/MP-SPDZ && make setup && make -j8 malicious-shamir-party.x
pip install gmpy2
export BCFL_MPSPDZ=~/MP-SPDZ
python test_phase2.py
```

### C2 (hardened): anonymous reputation and rewards
With `--onchain` (needs `--aggregator repsketch --secagg hardened --screening mpc`) nobody holds the link between a
client's rounds: not the server, not the committee, not the chain. Each client keeps its reputation
as a hiding commitment on `AnonLedger` (`chainEnv/contracts/c2/`) and proves every step with a
Groth16 proof (`zk/circuits`: join, upload, epoch update/exit, reward claim). Every round runs on
fresh per-round signing and box keys, bound on chain to the upload proof; the slot order is the
order of the round nullifiers. The server sees only each upload's tier (0 = screened, not
aggregated; 1-3 = aggregated, weighted), the committee posts each round's verdict root, and the
collusion check links a client's rounds by a secret tag inside the committee MPC
(BN254 field). Every client and every committee member runs as its own process: the client keeps
its secret and states, the members run the MPC parties and post the verdicts from their own MPC
outputs. Rewards vest over 3 epochs and are paid by tier x accepted
rounds; stakes come back on exit only with good reputation. Details, parameters, gas and the trusted
setup: `zk/README.md`. Tests: `python test_c2_p1.py` (circuits), `python test_c2_p2.py` (ledger,
Anvil), `python test_c2_p3.py` (hardened round on slots), `python test_c2_p4.py` (separate processes,
MPC collusion check by tag from the clients' shares; needs BCFL_MPSPDZ), `python test_c2_s0.py` (members
check their own shares, Step 0; needs BCFL_MPSPDZ, or `--ledger` for the chain part), `python test_c2_s1.py`
(committee Step 1: member stake, vote-out, standby replacement and the collusion-history backup; needs
BCFL_MPSPDZ, or `--ledger`; in runs: `--standby 2`). Stealthy collusion (non-IID backdoor that poisons
only part of each batch): `--collusion-rule group --collusion-threshold 0.45 --screen-excl-flagged`
(plaintext and MPC); `clipcol_eval.py` is the plaintext comparison that chose them. Evaluation:
`python c2_eval.py` (all attacks, IID / non-IID, 3 seeds, whitewash, Sybil, on-off, sleeper,
collusion), `python summarize_c2.py` (tables incl. linkage attacks and cost, `results/c2eval/summary.md`).

### C1 Phase 3: verifiable mask shares (Feldman VSS)
`--secagg hardened` shares each client's mask key and self-mask seed with Feldman VSS
(`server/aggregation_alg/secaggVSS.py`): shares travel in encrypted boxes, holders complain about
bad shares on the board, a client that does not answer is left out of the round, and every share
revealed at unmasking is checked before use (a wrong one is dropped and its holder named).
The Shamir threshold is t = floor(2n/3) + 1 (7 of 10), Bonawitz et al.'s bound 2t > n + n_C against a
malicious server with n_C < n/3 corrupted clients; every holder, the client itself included, reveals its share
(`--secagg-threshold` to change t). `--no-vss` is the Phase 1 round; `--c1-attack badshare|badreveal` attacks it. `python test_phase3.py`,
`./run_phase3.sh`.

### C1 Phase 4: malicious server
With `--secagg hardened` every board post is signed (Ed25519, `secure/signing.py`), and the server
anchors a digest of what it relayed at four points of the round (on chain with `--onchain`:
`AnonLedger.postAnchor`). Each client, holder and committee member checks its own view
against the anchor before uploading, revealing or accepting the new global model
(`chainfl/relay.py`). With `--screening mpc` the committee members receive the verdicts and the
accepted-sketch total from the MPC themselves and attest them; holders reveal only for an accepted
set those verdicts allow, and clients run the sum check publicly. `--no-server-checks` turns this
off; `--server-attack split_accepted|drop_deal|forge_complaint|wrong_model|fake_accept` is a
malicious server colluding with the `--num-malicious` clients. `python test_phase4.py`,
`./run_phase4.sh`.

### C1 Phase 5: proofs that the screening inputs come from the upload
With `--secagg hardened` each client commits to its update (Pedersen vector commitment) and to
its pair masks at upload time, and proves in zero knowledge (`secure/zk.py`,
`server/aggregation_alg/zkSecAgg.py`) that the sketch and the class input (squared class-row
norms) it gives the screening are those of the committed update; with `--screening mpc` the MPC
draws the coefficients after the inputs and outputs only masked binding values, so nothing extra
is revealed. The commitment is tied to the masked upload by pair-mask commitments (checked
pairwise, disputes settled with a DLEQ proof), the upload relation once the self-mask seed is
revealed, and an audit against rejected clients' rebuilt keys. A client caught lying is named and
kept out of the aggregate; the round goes on. `--no-zk` turns it off;
`--c1-attack sketchlie|commitlie|pairlie` (with `--attack signflip`) are the lies.
`python test_phase5.py`, `./run_phase5.sh`. The Rust extension gained a constant-time MSM and a
generator table: rebuild it (`cd crypto/bcfl_crypto && env -u CONDA_PREFIX maturin develop --release`).

## Relative Article
[1] [VeryFL Design] [VeryFL: A Verify Federated Learning Framework Embedded with Blockchain](http://106.52.19.28/resource/VeryFL.pdf)(Arxiv)

[2] [Model Copyright] [Tokenized Model: A Blockchain-Empowered Decentralized Model Ownership Verification Platform](http://106.52.19.28/resource/Tokenized.pdf)(Arxiv)

[3] [Overall Background] [Towards Reliable Utilization of AIGC: Blockchain-Empowered Ownership Verification Mechanism](https://ieeexplore.ieee.org/stamp/stamp.jsp?arnumber=10254223)(OJCS 2023)

[4] [Using VeryFL] [A decentralized federated learning framework via committee mechanism with convergence guarantee](https://arxiv.org/pdf/2108.00365.pdf)(TPDS 2022)