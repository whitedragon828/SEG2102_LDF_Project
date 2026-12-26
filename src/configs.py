"""The 7 configurations compared in the study (3 baselines + 3 single-layer ablations + full LDF)."""
from dataclasses import dataclass

from defenses import BlacklistGuard, ContractGuard, MLGuard, NoGuard


@dataclass(frozen=True)
class Cfg:
    key: str
    label: str
    guard: str          # none | blacklist | ml | contract
    validators: bool    # layer 2
    least_priv: bool    # layer 3 (appMin on the JS-disabled instance)
    use_where: bool     # False = $where refactored to a plain filter (part of full LDF)


CONFIGS = [
    Cfg("D0", "No defence", "none", False, False, True),
    Cfg("D1", "Regex blacklist", "blacklist", False, False, True),
    Cfg("D2", "ML classifier", "ml", False, False, True),
    Cfg("L1", "LDF layer 1 only", "contract", False, False, True),
    Cfg("L2", "LDF layer 2 only", "none", True, False, True),
    Cfg("L3", "LDF layer 3 only", "none", False, True, True),
    Cfg("LDF", "LDF (L1+L2+L3)", "contract", True, True, False),
]


def make_guard(cfg: Cfg, train_items=None):
    if cfg.guard == "none":
        return NoGuard()
    if cfg.guard == "blacklist":
        return BlacklistGuard()
    if cfg.guard == "contract":
        return ContractGuard()
    if cfg.guard == "ml":
        return MLGuard().fit(train_items)
    raise ValueError(cfg.guard)
