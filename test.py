import logging
import argparse
import random

from task import Task
import config.benchmark
from config.algorithm import RobustFL
from config.log import set_log_config
logger = logging.getLogger(__name__)
set_log_config()

#global_args, train_args = config.benchmark.FashionMNIST().get_args()
#global_args, train_args, algorithm = config.benchmark.Sign().get_args()

if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument('--benchmark', type=str, default="FashionMNIST", help="Running Benchmark(See ./config/benchmark.py)")
    # --- defense experiments (all optional; with none of these the original baseline runs unchanged) ---
    parser.add_argument('--aggregator', choices=['fedavg', 'similarity', 'median', 'krum', 'sketch', 'repsketch'], default=None,
                        help="Use the robust-FL pipeline with this aggregator")
    parser.add_argument('--attack', choices=['none', 'signflip', 'noise', 'freerider', 'labelflip', 'backdoor'],
                        default='none')
    parser.add_argument('--backdoor-target', type=int, default=0, help="backdoor: class the trigger maps to")
    parser.add_argument('--poison-frac', type=float, default=0.5,
                        help="backdoor: share of each malicious batch that gets the trigger")
    parser.add_argument('--num-malicious', type=int, default=0, help="First N clients are attackers")
    parser.add_argument('--attack-scale', type=float, default=5.0)
    parser.add_argument('--sim-threshold', type=float, default=0.1, help="similarity: min cosine")
    parser.add_argument('--mag-ratio', type=float, default=3.0, help="similarity: max norm ratio")
    parser.add_argument('--sketch-dim', type=int, default=64,
                        help="sketch (C1): size of the CountSketch the server screens on")
    parser.add_argument('--secagg', choices=['sim', 'dh', 'hardened'], default='sim',
                        help="sketch/repsketch: 'sim' = simulated float masks (earlier runs), "
                             "'dh' = real secure aggregation (Diffie-Hellman + Shamir shares), "
                             "'hardened' = Phase 1: field masks, commit-first uploads, committee "
                             "beacon sketch seed, sum check")
    parser.add_argument('--c1-attack', choices=['none', 'sketchlie', 'nullspace', 'badshare', 'badreveal',
                                                'commitlie', 'pairlie'],
                        default='none',
                        help="test attacker against C1 itself: 'sketchlie' = benign sketch + poisoned upload; "
                             "'nullspace' = poison the expected sketch cannot see (both need --attack signflip); "
                             "'badshare' = malicious clients hand out wrong mask shares and ignore complaints; "
                             "'badreveal' = malicious clients return wrong shares at unmasking; 'commitlie' = commit "
                             "to and report a harmless cover update, upload the poisoned one; 'pairlie' = the same, "
                             "also bending one pair-mask commitment (these need --attack signflip)")
    parser.add_argument('--no-zk', action='store_true',
                        help="--secagg hardened without Phase 5 (no commitments or proofs)")
    parser.add_argument('--no-server-checks', action='store_true',
                        help="--secagg hardened without Phase 4 (clients and holders trust what the server shows them)")
    parser.add_argument('--server-attack', default='none',
                        choices=['none', 'split_accepted', 'drop_deal', 'forge_complaint', 'fake_accept', 'wrong_model'],
                        help="test attacker: a malicious server (colluding with the --num-malicious clients)")
    parser.add_argument('--secagg-threshold', type=int, default=None,
                        help="--secagg hardened: Shamir threshold t for the mask shares (default floor(2n/3)+1, "
                             "Bonawitz et al.'s bound 2t > n + n_C against a malicious server; n = 10: t = 7)")
    parser.add_argument('--no-vss', action='store_true',
                        help="--secagg hardened without Phase 3 (plain Shamir shares instead of Feldman VSS)")
    parser.add_argument('--class-check', action='store_true',
                        help="sketch/repsketch: also reject clients whose output-layer class profile is an outlier")
    parser.add_argument('--class-mad', type=float, default=3.0, help="class check: robust z-score cut-off")
    parser.add_argument('--probation', type=int, default=0,
                        help="repsketch: rounds a re-registered identity stays out of aggregation (whitewashing fix)")
    parser.add_argument('--collusion-check', action='store_true',
                        help="sketch/repsketch: reject groups of >= 3 clients that push the same direction round after round")
    parser.add_argument('--collusion-rule', choices=['pairs', 'group'], default='pairs',
                        help="pairs: each flagged client has group-1 partners above the threshold; "
                             "group: a group whose mean pairwise cosine is above it")
    parser.add_argument('--rep-epoch-lag', action='store_true',
                        help="plaintext repsketch: reputation gates aggregation per epoch (--epoch-len), as in C2")
    parser.add_argument('--screen-excl-flagged', action='store_true',
                        help="leave the collusion-flagged clients out of the screening median (plaintext and MPC screening)")
    parser.add_argument('--clip', action='store_true',
                        help="repsketch/sketch (plaintext rounds): clip every upload to the median update norm "
                             "of the round before")
    parser.add_argument('--noise-lambda', type=float, default=0.0,
                        help="Gaussian noise of std lambda * clip bound on every coordinate of the aggregate")
    parser.add_argument('--collusion-threshold', type=float, default=0.5,
                        help="collusion check: average pairwise cosine (over the window) that counts two clients as partners")
    parser.add_argument('--screening', choices=['plain', 'mpc', 'mpc-check'], default='plain',
                        help="repsketch + --secagg hardened: run screening in plaintext at the server, or as an "
                             "MPC among the committee (MP-SPDZ, set BCFL_MPSPDZ); mpc-check runs both and compares")
    parser.add_argument('--dump-screening', default=None,
                        help="sketch/repsketch: save each round's screening inputs and verdicts (npz) to this folder")
    parser.add_argument('--rep-init', type=float, default=0.75, help="repsketch (C3): starting reputation")
    parser.add_argument('--rep-beta', type=float, default=0.7, help="repsketch: memory (higher = slower change)")
    parser.add_argument('--rep-tau', type=float, default=0.6, help="repsketch: minimum reputation to take part")
    parser.add_argument('--rep-penalty', type=float, default=0.5, help="repsketch: reputation multiplier on rejection")
    parser.add_argument('--dp-clip', type=float, default=None,
                        help="Local DP: clip each honest client's update to this L2 norm")
    parser.add_argument('--dp-sigma', type=float, default=0.0,
                        help="Local DP: Gaussian noise multiplier (noise std = sigma * clip)")
    parser.add_argument('--onchain', action='store_true',
                        help="C2: record pseudonymous commitments, verdicts, reputation and rewards on the chain")
    parser.add_argument('--epoch-len', type=int, default=5, help="C2: rounds per reputation/reward epoch")
    parser.add_argument('--standby', type=int, default=0,
                        help="C2 committee Step 1: standby members (staked) that take the seat of a member the "
                             "others vote out; > 0 also backs up the MPC's collusion history with the members")
    parser.add_argument('--reward-tau', type=float, default=0.9,
                        help="C2: minimum reputation to get rewards (keep above --rep-init so new identities earn nothing at first)")
    parser.add_argument('--attack-mode', choices=['always', 'onoff', 'sleeper'], default='always',
                        help="always: attack every round; onoff: alternate honest/attack every --attack-period rounds; "
                             "sleeper: honest for --attack-period rounds, then attack")
    parser.add_argument('--attack-period', type=int, default=5)
    parser.add_argument('--sybil', type=int, default=0,
                        help="C2: attacker registers this many extra idle accounts (never upload) to farm rewards")
    parser.add_argument('--c2-dump', default=None,
                        help="C2 evaluation: directory for each round's adversary view (chain, MPC outputs, "
                             "two members' shares) and the ground truth, for c2_linkage.py")
    parser.add_argument('--whitewash', action='store_true',
                        help="repsketch: an attacker below --rep-tau re-registers as a new identity (fresh reputation)")
    parser.add_argument('--rounds', type=int, default=None, help="Override communication rounds")
    parser.add_argument('--clients', type=int, default=None, help="Override the number of clients")
    parser.add_argument('--non-iid', action='store_true', help="Dirichlet split")
    parser.add_argument('--alpha', type=float, default=None, help="Dirichlet alpha (smaller = more skewed)")
    parser.add_argument('--seed', type=int, default=None)
    parser.add_argument('--no-client-test', action='store_true',
                        help="Skip per-client test each round (faster; global test acc is still logged)")
    parser.add_argument('--results', type=str, default=None, help="CSV path for per-round results")
    args = parser.parse_args()

    logger.info(f"Get benchmark {args.benchmark}")
    benchmark = config.benchmark.get_benchmark(args.benchmark)
    global_args, train_args, algorithm = benchmark.get_args()

    if args.seed is not None:
        import numpy as np, torch
        random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)
    if args.rounds is not None:
        global_args['communication_round'] = args.rounds
    if args.clients is not None:
        global_args['client_num'] = args.clients
    if args.non_iid:
        global_args['non-iid'] = True
    if args.alpha is not None:
        global_args['alpha'] = args.alpha
    global_args['onchain'] = args.onchain
    global_args['epoch_len'] = args.epoch_len
    global_args['standby'] = args.standby
    global_args['reward_tau'] = args.reward_tau
    global_args['attack_mode'] = args.attack_mode
    global_args['attack_period'] = args.attack_period
    global_args['whitewash'] = args.whitewash
    global_args['sybil'] = args.sybil
    global_args['c2_dump'] = args.c2_dump
    global_args['seed'] = args.seed
    global_args['backdoor_target'] = args.backdoor_target
    global_args['poison_frac'] = args.poison_frac
    if args.no_client_test:
        global_args['client_test'] = False

    if args.aggregator is not None:
        agg_kwargs = {}
        if args.aggregator == 'similarity':
            agg_kwargs = {'similarity_threshold': args.sim_threshold, 'magnitude_ratio': args.mag_ratio}
        elif args.aggregator in ('sketch', 'repsketch'):
            agg_kwargs = {'sketch_dim': args.sketch_dim, 'similarity_threshold': args.sim_threshold,
                          'magnitude_ratio': args.mag_ratio, 'seed': args.seed or 0,
                          'class_check': args.class_check, 'class_mad': args.class_mad,
                          'secagg': args.secagg, 'c1_attack': args.c1_attack, 'secagg_vss': not args.no_vss,
                          'server_checks': not args.no_server_checks, 'server_attack': args.server_attack,
                          'secagg_zk': not args.no_zk, 'secagg_threshold': args.secagg_threshold,
                          'collusion_check': args.collusion_check,
                          'collusion_threshold': args.collusion_threshold,
                          'collusion_rule': args.collusion_rule, 'clip': args.clip,
                          'noise_lambda': args.noise_lambda,
                          'screen_excl_flagged': args.screen_excl_flagged,
                          'dump_screening': args.dump_screening, 'screening': args.screening}
            if args.aggregator == 'repsketch':
                agg_kwargs.update({'reputation': True, 'rep_init': args.rep_init,
                                   'rep_beta': args.rep_beta, 'rep_tau': args.rep_tau,
                                   'rep_penalty': args.rep_penalty, 'probation': args.probation,
                                   'rep_epoch_lag': args.epoch_len if args.rep_epoch_lag else 0})
        elif args.aggregator == 'krum':
            agg_kwargs = {'num_byzantine': max(args.num_malicious, 1)}
        algorithm = RobustFL(aggregator=args.aggregator,
                             attack=args.attack,
                             malicious=range(args.num_malicious),
                             attack_scale=args.attack_scale,
                             seed=args.seed or 0,
                             agg_kwargs=agg_kwargs,
                             dp_clip=args.dp_clip,
                             dp_sigma=args.dp_sigma)
        name = f"{args.benchmark}_{args.aggregator}_{args.attack}{args.num_malicious}"
        if args.aggregator in ('sketch', 'repsketch'):
            name += f"_k{args.sketch_dim}"
            if args.class_check:
                name += f"_cls{args.class_mad:g}"
            if args.secagg in ('dh', 'hardened'):
                name += "_dh" if args.secagg == 'dh' else "_hard"
            if args.collusion_check:
                name += "_col" if args.collusion_threshold == 0.5 else f"_col{args.collusion_threshold:g}"
                if args.collusion_rule == 'group':
                    name += "grp"
            if args.rep_epoch_lag:
                name += "_lag"
            if args.screen_excl_flagged:
                name += "_sxf"
            if args.clip:
                name += "_clip"
            if args.noise_lambda:
                name += f"_nl{args.noise_lambda:g}"
            if args.screening != 'plain':
                name += "_mpc" if args.screening == 'mpc' else "_mpcchk"
            if args.probation:
                name += f"_prob{args.probation}"
            if args.c1_attack != 'none':
                name += f"_c1{args.c1_attack}"
            if args.no_vss and args.secagg == 'hardened':
                name += "_novss"
            if args.server_attack != 'none':
                name += f"_srv{args.server_attack}"
            if args.no_server_checks and args.secagg == 'hardened':
                name += "_nochecks"
            if args.no_zk and args.secagg == 'hardened':
                name += "_nozk"
        if args.attack_mode != 'always':
            name += f"_{args.attack_mode}{args.attack_period}"
        if args.whitewash:
            name += "_ww"
        if args.sybil:
            name += f"_sybil{args.sybil}"
        if args.onchain:
            name += f"_rt{args.reward_tau:g}"
        if args.dp_clip:
            name += f"_dp{args.dp_clip:g}-{args.dp_sigma:g}"
            from server.aggregation_alg.robustAgg import dp_epsilon
            eps = dp_epsilon(args.dp_sigma, global_args['communication_round'])
            print(f"DP: clip {args.dp_clip}, sigma {args.dp_sigma}, "
                  f"epsilon after {global_args['communication_round']} rounds = {eps:.2f} (delta 1e-5)")
        if args.seed is not None:
            name += f"_seed{args.seed}"
        global_args['results_csv'] = args.results or f"results/{name}.csv"
        logger.info(f"Robust FL run: {name}")
        print(f"Run: {name} -> {global_args['results_csv']}")
    elif args.results:
        global_args['results_csv'] = args.results

    logger.info("--training start--")
    logger.info("Get Global args dataset: %s, model: %s",global_args['dataset'], global_args['model'])
    classification_task = Task(global_args=global_args, train_args=train_args, algorithm=algorithm)
    classification_task.run()
