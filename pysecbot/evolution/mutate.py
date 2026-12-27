"""Seeded mutations for genomes and adversarial input perturbations."""

from pysecbot.evolution.catalog import CATALOG, NOISY_RULE_IDS, SAFE_RULE_IDS
from pysecbot.evolution.config import copy_genome
from pysecbot.evolution.stress import CASES, PERTURBATIONS, perturb_code


BUILTIN_RULE_IDS = (
    "py-eval",
    "py-pickle",
    "py-os-system",
    "py-sql-fstring",
    "js-innerhtml",
    "tf-s3-acl",
    "iam-wildcard-action",
    "secret-aws-key",
)


def mutate_genome(genome, rng):
    candidate = copy_genome(genome)
    roll = rng.random()
    if roll < 0.46:
        _toggle_extra(candidate, rng)
    elif roll < 0.62:
        _enable_safe(candidate, rng)
    elif roll < 0.72:
        _disable_extra(candidate, rng)
    elif roll < 0.82:
        _nudge_secret_len(candidate, rng)
    elif roll < 0.92:
        _nudge_severity(candidate, rng)
    else:
        _toggle_builtin(candidate, rng)
    return candidate


def _toggle_extra(genome, rng):
    rule_id = rng.choice([item["id"] for item in CATALOG])
    enabled = list(genome["enabled_extra"])
    if rule_id in enabled:
        enabled.remove(rule_id)
    else:
        enabled.append(rule_id)
    genome["enabled_extra"] = enabled


def _enable_safe(genome, rng):
    enabled = list(genome["enabled_extra"])
    missing = [rule_id for rule_id in SAFE_RULE_IDS if rule_id not in enabled]
    if missing:
        enabled.append(rng.choice(missing))
    elif NOISY_RULE_IDS:
        enabled.append(rng.choice(list(NOISY_RULE_IDS)))
    genome["enabled_extra"] = enabled


def _disable_extra(genome, rng):
    enabled = list(genome["enabled_extra"])
    if enabled:
        enabled.remove(rng.choice(enabled))
    genome["enabled_extra"] = enabled


def _nudge_secret_len(genome, rng):
    delta = rng.choice((-2, -1, 1, 2, 3))
    genome["secret_min_len"] = max(3, min(int(genome["secret_min_len"]) + delta, 32))


def _nudge_severity(genome, rng):
    key = rng.choice(("critical", "high", "medium", "low"))
    delta = rng.choice((-10, -5, 5, 10))
    bonus = dict(genome["severity_bonus"])
    bonus[key] = max(0, min(int(bonus[key]) + delta, 80))
    genome["severity_bonus"] = bonus


def _toggle_builtin(genome, rng):
    rule_id = rng.choice(BUILTIN_RULE_IDS)
    disabled = list(genome["disabled_builtin"])
    if rule_id in disabled:
        disabled.remove(rule_id)
    else:
        disabled.append(rule_id)
    genome["disabled_builtin"] = disabled


def mutate_input(rng, cases=None):
    pool = list(cases if cases is not None else CASES)
    case = dict(rng.choice(pool))
    kind = rng.choice(PERTURBATIONS)
    case["code"] = perturb_code(case["code"], kind)
    case["perturbation"] = kind
    case["source_id"] = case["id"]
    case["id"] = "%s::%s" % (case["id"], kind)
    return case
