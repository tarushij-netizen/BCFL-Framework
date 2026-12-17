"""
C2 R3: local training inside a client's own process.

The client loads the dataset itself and keeps only its own shard (the indices are the
experiment's data split, fixed at the start), builds the model, trains it on the global model it
received and checked, and turns the result into its update. An attacker's behaviour (data
poisoning, model poisoning, the timing schedule) and an honest client's local DP noise are
applied here, by the client, never by the server.
"""
import importlib

import numpy as np


def _cls(path):
    mod, name = path.rsplit(".", 1)
    return getattr(importlib.import_module(mod), name)


class LocalTrainer:
    """cfg: dataset, model, class_num, indices, batch_size, trainer, client (import paths),
    train_args, index, seed, malicious, attack, attack_scale, backdoor_target, poison_frac,
    dp_clip, dp_sigma, attack_mode, attack_period."""

    def __init__(self, cfg):
        import torch
        from torch.utils.data import DataLoader, SubsetRandomSampler

        from dataset.DatasetFactory import DatasetFactory
        from model.ModelFactory import ModelFactory
        self.cfg = dict(cfg)
        # the clients train at the same time, one process each: one thread each, not all cores each
        torch.set_num_threads(int(cfg.get("threads", 1)))
        torch.manual_seed(int(cfg["seed"]) * 1009 + int(cfg["index"]))
        np.random.seed(int(cfg["seed"]) * 1009 + int(cfg["index"]))
        data = DatasetFactory().get_dataset(cfg["dataset"], True)
        loader = DataLoader(dataset=data, batch_size=int(cfg["batch_size"]),
                            sampler=SubsetRandomSampler(list(cfg["indices"])), num_workers=0)
        self.malicious = bool(cfg["malicious"])
        self.attack = cfg.get("attack", "none")
        if self.malicious and self.attack in ("labelflip", "backdoor"):
            from client.poisonedLoader import PoisonedLoader
            loader = PoisonedLoader(loader, self.attack, num_classes=int(cfg["class_num"]),
                                    target=int(cfg.get("backdoor_target", 0)),
                                    poison_frac=float(cfg.get("poison_frac", 0.5)))
        model = ModelFactory().get_model(model=cfg["model"], class_num=int(cfg["class_num"]))
        self.client = _cls(cfg["client"])(cfg["client_id"], loader, model, _cls(cfg["trainer"]),
                                          cfg["train_args"], None, None)
        self._rng = np.random.default_rng(int(cfg["seed"]) * 7919 + int(cfg["index"]))
        self._dp_rng = np.random.default_rng(int(cfg["seed"]) + 12345 + int(cfg["index"]))

    def attacking(self, rnd):
        from client.poisonedLoader import SCHEDULE, attack_on
        SCHEDULE.update({"mode": self.cfg.get("attack_mode", "always"),
                         "period": self.cfg.get("attack_period", 5), "round": int(rnd)})
        return self.malicious and self.attack != "none" and attack_on(rnd)

    def train(self, rnd, global_state):
        """Train one round from global_state; returns the state dict it would upload (attack
        and DP applied)."""
        from server.aggregation_alg.robustAgg import MODEL_ATTACKS, poison_state_dict, privatize_state_dict
        from server.aggregation_alg.similarityAgg import snapshot_state_dict
        self.attacking(rnd)                          # sets the schedule the poisoned loader reads
        global_state = _to_torch(global_state)
        self.client.load_state_dict(global_state)
        self.client.train(epoch=rnd)
        local = snapshot_state_dict(self.client.get_model_state_dict())
        prev = snapshot_state_dict(global_state)
        if self.cfg.get("dp_clip") and not (self.malicious and self.attack != "none"):
            local, _ = privatize_state_dict(local, prev, float(self.cfg["dp_clip"]), float(self.cfg["dp_sigma"]),
                                            self._dp_rng)
        if self.attack in MODEL_ATTACKS and self.attacking(rnd):
            local = poison_state_dict(local, prev, self.attack, float(self.cfg.get("attack_scale", 5.0)), self._rng)
        return local

    def load(self, state):
        self.client.load_state_dict(_to_torch(state))


def _to_torch(state):
    """States arrive as numpy arrays (c2net.to_wire); the model wants tensors."""
    import torch
    from collections import OrderedDict
    return OrderedDict((k, v if isinstance(v, torch.Tensor) else torch.from_numpy(np.array(v, copy=True)))
                       for k, v in state.items())
