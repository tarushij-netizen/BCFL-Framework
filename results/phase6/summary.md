# Phase 6 results

## Main: accuracy, backdoor success, attacker uploads that reached the model

### IID

| attack | defence | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|---|
| none | fedavg | 3 | 74.3 ± 1.5 | – | – | – | 0 ± 0 |
| none | median | 3 | 74.2 ± 1.5 | – | – | – | 0 ± 0 |
| none | krum | 3 | 72.2 ± 2.4 | – | – | – | 270 ± 0 |
| none | full | 2 | 14.3 ± 1.2 | – | – | – | 0 ± 0 |
| signflip | fedavg | 3 | 10.0 ± 0.0 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | median | 3 | 71.8 ± 0.4 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | krum | 3 | 71.5 ± 2.3 | – | – | 0 ± 0 | 180 ± 0 |
| labelflip | fedavg | 3 | 54.4 ± 4.4 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | median | 3 | 72.9 ± 1.0 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | krum | 3 | 71.5 ± 2.3 | – | – | 0 ± 0 | 180 ± 0 |
| backdoor | fedavg | 3 | 74.0 ± 0.7 | 88.1 ± 1.4 | 88.3 ± 1.2 | 90 ± 0 | 0 ± 0 |
| backdoor | median | 3 | 73.7 ± 1.2 | 4.0 ± 0.3 | 5.0 ± 0.3 | 90 ± 0 | 0 ± 0 |
| backdoor | krum | 3 | 71.5 ± 2.3 | 1.8 ± 1.0 | 6.8 ± 1.3 | 0 ± 0 | 180 ± 0 |

### non-IID (Dirichlet 0.5)

| attack | defence | n | final acc (%) | final ASR (%) | max ASR r≥3 (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|---|
| none | fedavg | 3 | 69.6 ± 1.5 | – | – | – | 0 ± 0 |
| none | median | 3 | 65.9 ± 1.0 | – | – | – | 0 ± 0 |
| none | krum | 3 | 48.7 ± 1.8 | – | – | – | 270 ± 0 |
| signflip | fedavg | 3 | 10.0 ± 0.0 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | median | 3 | 50.7 ± 7.6 | – | – | 90 ± 0 | 0 ± 0 |
| signflip | krum | 3 | 47.4 ± 3.4 | – | – | 0 ± 0 | 180 ± 0 |
| labelflip | fedavg | 3 | 53.4 ± 5.2 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | median | 3 | 58.2 ± 6.8 | – | – | 90 ± 0 | 0 ± 0 |
| labelflip | krum | 3 | 46.2 ± 0.7 | – | – | 0 ± 0 | 180 ± 0 |
| backdoor | fedavg | 3 | 69.7 ± 1.3 | 90.1 ± 0.2 | 90.2 ± 0.4 | 90 ± 0 | 0 ± 0 |
| backdoor | median | 3 | 64.8 ± 2.8 | 8.7 ± 3.9 | 11.4 ± 5.2 | 90 ± 0 | 0 ± 0 |
| backdoor | krum | 3 | 48.7 ± 1.8 | 68.2 ± 43.2 | 81.3 ± 26.2 | 19 ± 12 | 199 ± 12 |

## Screening inside the committee MPC (non-IID)

| attack | system | n | final acc (%) | final ASR (%) | attacker uploads in | honest rejections |
|---|---|---|---|---|---|---|

## Attacks on the protocol (full system, IID)

| attack | n | final acc (%) | rounds lost | clients named / left out | rounds with bad shares named | server alarms (rounds) | privacy breaches | wrong models caught |
|---|---|---|---|---|---|---|---|---|

## Cost per round (seconds; one run at a time on this machine; the 10 clients are simulated in one process, so client-side work is summed over all clients)

| configuration | rounds | round total | local training | aggregation (server + clients' crypto) | of which proofs (ZK) | of which MPC |
|---|---|---|---|---|---|---|
| fedavg | 9 | 8.43 | 8.43 | 0.00 | 0.00 | 0.00 |
| median | 9 | 8.41 | 8.41 | 0.00 | 0.00 | 0.00 |
| krum | 9 | 8.45 | 8.45 | 0.00 | 0.00 | 0.00 |

