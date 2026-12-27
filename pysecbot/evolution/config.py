"""Rule genome load, copy, and process-wide activation."""

import copy
import json
import os
import re

from pysecbot.evolution.catalog import CATALOG_BY_ID


DEFAULT_SEVERITY_BONUS = {
    "critical": 40,
    "high": 25,
    "medium": 10,
    "low": 5,
}

_ACTIVE = None
_COMPILED = {}


def champion_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "champion.json")


def baseline_genome():
    return {
        "enabled_extra": [],
        "secret_min_len": 6,
        "severity_bonus": dict(DEFAULT_SEVERITY_BONUS),
        "disabled_builtin": [],
    }


def normalize_genome(raw):
    genome = baseline_genome()
    if not raw:
        return genome
    enabled = []
    for rule_id in raw.get("enabled_extra") or []:
        if rule_id in CATALOG_BY_ID and rule_id not in enabled:
            enabled.append(rule_id)
    genome["enabled_extra"] = enabled
    try:
        secret_min_len = int(raw.get("secret_min_len", 6))
    except (TypeError, ValueError):
        secret_min_len = 6
    genome["secret_min_len"] = max(3, min(secret_min_len, 32))
    bonus = dict(DEFAULT_SEVERITY_BONUS)
    incoming = raw.get("severity_bonus") or {}
    for key in bonus:
        if key in incoming:
            try:
                bonus[key] = int(incoming[key])
            except (TypeError, ValueError):
                pass
            bonus[key] = max(0, min(bonus[key], 80))
    genome["severity_bonus"] = bonus
    disabled = []
    for rule_id in raw.get("disabled_builtin") or []:
        if rule_id and rule_id not in disabled:
            disabled.append(str(rule_id))
    genome["disabled_builtin"] = disabled
    return genome


def copy_genome(genome):
    return copy.deepcopy(normalize_genome(genome))


def genome_key(genome):
    item = normalize_genome(genome)
    return json.dumps(item, sort_keys=True, separators=(",", ":"))


def load_champion(path=None):
    path = path or champion_path()
    if not os.path.isfile(path):
        return baseline_genome()
    with open(path, "r") as handle:
        payload = json.load(handle)
    return normalize_genome(payload)


def save_champion(genome, path=None):
    path = path or champion_path()
    payload = normalize_genome(genome)
    directory = os.path.dirname(path)
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return path


def set_active_genome(genome):
    global _ACTIVE
    _ACTIVE = normalize_genome(genome)
    _COMPILED.clear()
    return _ACTIVE


def reset_active_genome():
    global _ACTIVE
    _ACTIVE = None
    _COMPILED.clear()


def get_active_genome():
    if _ACTIVE is not None:
        return _ACTIVE
    return load_champion()


def compiled_extra_rules(genome=None):
    genome = normalize_genome(genome if genome is not None else get_active_genome())
    key = genome_key(genome)
    cached = _COMPILED.get(key)
    if cached is not None:
        return cached
    compiled = []
    for rule_id in genome["enabled_extra"]:
        spec = CATALOG_BY_ID[rule_id]
        compiled.append((spec, re.compile(spec["pattern"], re.I | re.S)))
    _COMPILED[key] = compiled
    return compiled
