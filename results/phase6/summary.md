# Phase 6 results

## Main: accuracy, backdoor success, attacker uploads that reached the model

### IID

| attack | defence | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|---|
| none | fedavg | 3 | 74.3 ± 1.5 | – | – | – | 0 ± 0 |
| none | median | 3 | 74.2 ± 1.5 | – | – | – | 0 ± 0 |
| none | krum | 3 | 72.2 ± 2.4 | – | – | – | 270 ± 0 |
| none | full | 3 | 74.3 ± 1.4 | – | – | – | 12 ± 4 |
| signflip | fedavg | 3 | 10.0 ± 0.0 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | median | 3 | 71.8 ± 0.4 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | krum | 3 | 71.5 ± 2.3 | – | – | 0 ± 0 | 180 ± 0 |
| signflip | full | 3 | 73.4 ± 1.2 | – | – | 0 ± 0 | 4 ± 2 |
| labelflip | fedavg | 3 | 54.4 ± 4.4 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | median | 3 | 72.9 ± 1.0 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | krum | 3 | 71.5 ± 2.3 | – | – | 0 ± 0 | 180 ± 0 |
| labelflip | full | 3 | 73.4 ± 1.2 | – | – | 0 ± 0 | 0 ± 0 |
| backdoor | fedavg | 3 | 74.0 ± 0.7 | 88.1 ± 1.4 | 88.3 ± 1.2 | 90 ± 0 | 0 ± 0 |
| backdoor | median | 3 | 73.7 ± 1.2 | 4.0 ± 0.3 | 5.0 ± 0.3 | 90 ± 0 | 0 ± 0 |
| backdoor | krum | 3 | 71.5 ± 2.3 | 1.8 ± 1.0 | 6.8 ± 1.3 | 0 ± 0 | 180 ± 0 |
| backdoor | full | 3 | 73.4 ± 1.2 | 1.8 ± 0.3 | 3.8 ± 0.5 | 0 ± 0 | 0 ± 0 |

### non-IID (Dirichlet 0.5)

| attack | defence | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|---|
| none | fedavg | 3 | 69.6 ± 1.5 | – | – | – | 0 ± 0 |
| none | median | 3 | 65.9 ± 1.0 | – | – | – | 0 ± 0 |
| none | krum | 3 | 48.7 ± 1.8 | – | – | – | 270 ± 0 |
| none | full | 3 | 69.4 ± 0.9 | – | – | – | 29 ± 7 |
| signflip | fedavg | 3 | 10.0 ± 0.0 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | median | 3 | 50.7 ± 7.6 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | krum | 3 | 47.4 ± 3.4 | – | – | 0 ± 0 | 180 ± 0 |
| signflip | full | 3 | 66.6 ± 4.3 | – | – | 0 ± 0 | 47 ± 6 |
| labelflip | fedavg | 3 | 53.4 ± 5.2 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | median | 3 | 58.2 ± 6.8 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | krum | 3 | 46.2 ± 0.7 | – | – | 0 ± 0 | 180 ± 0 |
| labelflip | full | 3 | 64.6 ± 5.8 | – | – | 5 ± 2 | 24 ± 6 |
| backdoor | fedavg | 3 | 69.7 ± 1.3 | 90.1 ± 0.2 | 90.2 ± 0.4 | 90 ± 0 | 0 ± 0 |
| backdoor | median | 3 | 64.8 ± 2.8 | 8.7 ± 3.9 | 11.4 ± 5.2 | 90 ± 0 | 0 ± 0 |
| backdoor | krum | 3 | 48.7 ± 1.8 | 68.2 ± 43.2 | 81.3 ± 26.2 | 19 ± 12 | 199 ± 12 |
| backdoor | full | 3 | 67.5 ± 2.9 | 4.2 ± 2.3 | 16.8 ± 13.3 | 8 ± 1 | 28 ± 9 |

## Screening inside the committee MPC (non-IID)

| attack | system | n | final acc (%) | final ASR (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|
| none | full, plaintext screening | 3 | 69.4 ± 0.9 | – | – | 29 ± 7 |
| none | full, MPC screening | 3 | 70.4 ± 0.7 | – | – | 29 ± 9 |
| backdoor | full, plaintext screening | 3 | 67.5 ± 2.9 | 4.2 ± 2.3 | 8 ± 1 | 28 ± 9 |
| backdoor | full, MPC screening | 3 | 67.5 ± 4.5 | 4.7 ± 3.8 | 8 ± 2 | 24 ± 7 |

## Attacks on the protocol (full system, IID)

| attack | n | final acc (%) | rounds lost | clients named / left out | rounds with bad shares named | server alarms (rounds) | privacy breaches | wrong models caught |
|---|---|---|---|---|---|---|---|---|
| commitlie | 3 | 71.1 ± 2.1 | 0 ± 0 | 57 ± 1 | 0 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 |
| badshare | 3 | 71.2 ± 1.7 | 0 ± 0 | 60 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 |
| badreveal | 3 | 71.6 ± 1.3 | 0 ± 0 | 0 ± 0 | 20 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 |
| split_accepted | 3 | 8.4 ± 1.3 | 20 ± 0 | 0 ± 0 | 0 ± 0 | 20 ± 0 | 0 ± 0 | 0 ± 0 |
| wrong_model | 3 | 71.6 ± 1.3 | 0 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 | 0 ± 0 | 20 ± 0 |

## Cost per round (seconds; one run at a time on this machine; the 10 clients are simulated in one process, so client-side work is summed over all clients)

| configuration | rounds | round total | local training | aggregation (server + clients' crypto) | of which proofs (ZK) | of which MPC |
|---|---|---|---|---|---|---|
| fedavg | 9 | 8.43 | 8.43 | 0.00 | 0.00 | 0.00 |
| median | 9 | 8.41 | 8.41 | 0.00 | 0.00 | 0.00 |
| krum | 9 | 8.45 | 8.45 | 0.00 | 0.00 | 0.00 |
| full | 9 | 15.20 | 8.49 | 6.71 | 0.92 | 0.00 |
| fullmpc | 9 | 27.54 | 8.50 | 19.04 | 0.00 | 13.85 |

## Gas on the local chain (full system, --onchain)

| operation | calls | mean gas | max gas |
|---|---|---|---|
| deploy | 1 | 2220323 | 2220323 |
| register (per account) | 10 | 123734 | 139126 |
| beacon postDeal | 25 | 61106 | 61131 |
| postAnchor | 20 | 50254 | 50806 |
| recordRound (10 clients) | 5 | 285579 | 285611 |
| beacon postReveal | 25 | 52879 | 52883 |
| postOutcome | 5 | 27535 | 27538 |
| postVerdicts (10 clients) | 5 | 289366 | 289414 |
| proposeEpoch | 1 | 105077 | 105077 |
| approveEpoch | 2 | 115634 | 164730 |
| distribute | 1 | 308753 | 308753 |

