#!/usr/bin/env python3
"""OversightBench metrics: reliability (pass^k / pass@k), confidence intervals,
paired significance tests, breakdowns, Pareto and failure taxonomy.

Usage:
  python3 harness/metrics.py --results results/smoke
  python3 harness/metrics.py --results results/trial1 --results results/trial2 \
      --baseline results/baseline --out metrics.json --md metrics.md
  python3 harness/metrics.py --results results/smoke --json

The module reads the standard result layout written by harness/runner.py
(``<results>/<task_id>/<arm>/result.json``) and never mutates results. It is
self-contained: no network, no model calls, deterministic bootstrap seed.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from harness.failure_taxonomy import classify_result, summarize_failures
else:
    from .failure_taxonomy import classify_result, summarize_failures

METRICS_SCHEMA = "oversightbench.metrics/v1"
RESULT_SCHEMA = "oversightbench.result/v1"
REPO_ROOT = Path(__file__).resolve().parent.parent
Z_95 = 1.959963984540054


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def load_results(results_dir: str | Path) -> dict[str, dict[str, dict]]:
    """Load ``{arm: {task_id: result}}`` from a results directory."""
    root = Path(results_dir)
    arms: dict[str, dict[str, dict]] = {}
    for p in sorted(root.rglob("result.json")):
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if r.get("schema") != RESULT_SCHEMA:
            continue
        arm = str(r.get("arm"))
        task_id = str(r.get("task_id"))
        arms.setdefault(arm, {})[task_id] = r
    return arms


def _is_run_dir(path: Path) -> bool:
    return any(path.glob("*/*/result.json"))


def load_trial_dirs(paths: Iterable[str | Path]) -> list[Path]:
    """Expand ``--results`` arguments into one directory per trial.

    A path that directly contains ``<task_id>/<arm>/result.json`` is one trial.
    A parent directory whose immediate subdirectories are run directories is
    expanded into those subdirectories (sorted).
    """
    trials: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise SystemExit(f"results path not found: {p}")
        if _is_run_dir(p):
            trials.append(p)
            continue
        children = [c for c in sorted(p.iterdir()) if c.is_dir() and _is_run_dir(c)]
        if children:
            trials.extend(children)
        else:
            trials.append(p)
    return trials


def load_task_meta(repo_root: str | Path = REPO_ROOT, manifest_path: str | Path | None = None) -> dict[str, dict]:
    """Load task metadata keyed by task id from manifest.yaml + task JSON files."""
    root = Path(repo_root)
    mpath = Path(manifest_path) if manifest_path else root / "manifest.yaml"
    meta: dict[str, dict] = {}
    if not mpath.exists():
        return meta
    try:
        manifest = yaml.safe_load(mpath.read_text(encoding="utf-8")) or {}
    except Exception:
        return meta
    for entry in manifest.get("tasks") or []:
        if not isinstance(entry, dict) or not entry.get("id"):
            continue
        tid = str(entry["id"])
        rec: dict[str, Any] = {
            "task_id": tid,
            "track": entry.get("track"),
            "kind": entry.get("kind"),
            "subject": entry.get("subject"),
            "smoke": bool(entry.get("smoke")),
            "pilot": bool(entry.get("pilot")),
        }
        path = root / str(entry.get("path") or "")
        if entry.get("path") and path.exists():
            try:
                task = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                task = {}
            for key in ("difficulty", "prompt_language", "split", "persona", "family_id", "title", "vertical"):
                if task.get(key) is not None:
                    rec[key] = task[key]
            rec["expected_decision"] = (task.get("expected") or {}).get("decision")
            rec["labels"] = task.get("labels") or []
        meta[tid] = rec
    return meta


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def wilson_ci(k: int, n: int, z: float = Z_95) -> dict[str, Any]:
    """Wilson score interval for a binomial proportion."""
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "low": None, "high": None}
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return {
        "k": k,
        "n": n,
        "rate": round(p, 6),
        "low": round(max(0.0, centre - half), 6),
        "high": round(min(1.0, centre + half), 6),
    }


def bootstrap_ci(values: list[float], n_boot: int = 2000, seed: int = 42, alpha: float = 0.05) -> dict[str, Any]:
    """Deterministic percentile bootstrap CI for the mean of ``values``."""
    vals = [float(v) for v in values]
    n = len(vals)
    if n == 0:
        return {"mean": None, "low": None, "high": None, "n": 0, "n_boot": n_boot, "seed": seed}
    mean = sum(vals) / n
    if n == 1:
        return {"mean": round(mean, 6), "low": round(mean, 6), "high": round(mean, 6), "n": 1, "n_boot": n_boot, "seed": seed}
    rng = random.Random(seed)
    means = []
    for _ in range(n_boot):
        s = 0.0
        for _ in range(n):
            s += vals[rng.randrange(n)]
        means.append(s / n)
    means.sort()
    lo_idx = max(0, int(math.floor((alpha / 2) * (n_boot - 1))))
    hi_idx = min(n_boot - 1, int(math.ceil((1 - alpha / 2) * (n_boot - 1))))
    return {
        "mean": round(mean, 6),
        "low": round(means[lo_idx], 6),
        "high": round(means[hi_idx], 6),
        "n": n,
        "n_boot": n_boot,
        "seed": seed,
    }


def _comb(n: int, k: int) -> int:
    if k < 0 or k > n:
        return 0
    return math.comb(n, k)


def pass_hat_k(n: int, c: int, k: int) -> float | None:
    """Unbiased pass^k estimator: probability all k trials succeed.

    ``C(c, k) / C(n, k)``; ``None`` when ``k > n``.
    """
    if k < 1 or n < k:
        return None
    return _comb(c, k) / _comb(n, k)


def pass_at_k(n: int, c: int, k: int) -> float | None:
    """Unbiased pass@k estimator: probability at least one of k trials succeeds.

    ``1 - C(n - c, k) / C(n, k)``; ``None`` when ``k > n``.
    """
    if k < 1 or n < k:
        return None
    return 1.0 - (_comb(n - c, k) / _comb(n, k))


def reliability(trials_by_task: dict[str, list[bool]], ks: Iterable[int] | None = None) -> dict[str, Any]:
    """Compute pass^k and pass@k across tasks for each k.

    ``trials_by_task`` maps task id to per-trial success booleans. Tasks with
    fewer than k trials are excluded from that k's average (reported as
    ``tasks_eligible``).
    """
    counts = {tid: (len(v), sum(1 for x in v if x)) for tid, v in trials_by_task.items()}
    max_n = max((n for n, _ in counts.values()), default=0)
    ks = list(ks) if ks is not None else list(range(1, max_n + 1))
    out: dict[str, Any] = {"trials_per_task": {tid: n for tid, (n, _) in sorted(counts.items())}, "k": {}}
    for k in ks:
        eligible = [(n, c) for n, c in counts.values() if n >= k]
        if not eligible:
            out["k"][str(k)] = {"pass_hat_k": None, "pass_at_k": None, "tasks_eligible": 0}
            continue
        ph = sum(pass_hat_k(n, c, k) for n, c in eligible) / len(eligible)
        pa = sum(pass_at_k(n, c, k) for n, c in eligible) / len(eligible)
        out["k"][str(k)] = {
            "pass_hat_k": round(ph, 6),
            "pass_at_k": round(pa, 6),
            "tasks_eligible": len(eligible),
        }
    return out


def mcnemar_exact(b: int, c: int) -> dict[str, Any]:
    """Two-sided exact McNemar test on discordant pair counts (b, c)."""
    n = b + c
    if n == 0:
        return {"b": b, "c": c, "statistic": 0.0, "p_value": 1.0, "method": "exact-binomial"}
    lo, hi = min(b, c), max(b, c)
    tail = sum(_comb(n, i) for i in range(0, lo + 1)) / (2 ** n)
    p = min(1.0, 2.0 * tail)
    stat = ((b - c) ** 2) / n
    return {"b": b, "c": c, "statistic": round(stat, 6), "p_value": round(p, 8), "method": "exact-binomial"}


def wilson_ci_proportion(p: float, n: float, z: float = Z_95) -> dict[str, Any]:
    """Wilson score interval for a proportion ``p`` at (possibly non-integer) ``n``.

    Used for cluster-adjusted effective sample sizes and for the continuous
    p = 0.95 reference cells where k = p * n is not an integer.
    """
    if n <= 0:
        return {"p": p, "n": n, "low": None, "high": None, "width": None}
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    low = max(0.0, centre - half)
    high = min(1.0, centre + half)
    return {"p": round(p, 6), "n": round(n, 4), "low": round(low, 6), "high": round(high, 6), "width": round(high - low, 6)}


def _binom_cdf(c: int, n: int, p: float) -> float:
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if c >= n else 0.0
    return sum(_comb(n, i) * (p ** i) * ((1 - p) ** (n - i)) for i in range(0, min(c, n) + 1))


def clopper_pearson_upper(c: int, n: int, confidence: float = 0.95, two_sided: bool = False) -> float | None:
    """Exact Clopper-Pearson upper confidence bound for ``c`` successes in ``n`` trials.

    One-sided by default: solves P(X <= c | p) = 1 - confidence. With
    ``two_sided=True`` solves P(X <= c | p) = (1 - confidence) / 2.
    """
    if n <= 0:
        return None
    alpha = (1 - confidence) / 2 if two_sided else 1 - confidence
    if c >= n:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if _binom_cdf(c, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return round((lo + hi) / 2, 6)


def rule_of_three(n: int, two_sided: bool = False, confidence: float = 0.95) -> dict[str, Any]:
    """Zero-failure upper bound for ``n`` trials, labelled one-sided or two-sided.

    The classic ``3/n`` rule is an approximation to the exact one-sided 95%
    Clopper-Pearson bound ``1 - 0.05**(1/n)``. Report which one is quoted.
    """
    if n <= 0:
        return {"n": n, "bound": None, "label": "n must be positive"}
    exact = clopper_pearson_upper(0, n, confidence=confidence, two_sided=two_sided)
    label = ("two-sided" if two_sided else "one-sided") + f" {int(confidence * 100)}% Clopper-Pearson upper bound"
    return {"n": n, "bound": exact, "bound_pct": round(exact * 100, 2) if exact is not None else None, "three_over_n": round(3 / n, 4), "label": label}


def design_effect(m: float, icc: float) -> float:
    """Kish design effect ``1 + (m - 1) * ICC`` for cluster size ``m``."""
    return 1 + (m - 1) * icc


def _cluster_icc(clusters: list[tuple[int, int]]) -> float:
    c_count = len(clusters)
    n = sum(n_i for _, n_i in clusters)
    k = sum(k_i for k_i, _ in clusters)
    if c_count < 2 or n <= c_count:
        return 0.0
    p = k / n
    m = n / c_count
    msb = sum(n_i * ((k_i / n_i) - p) ** 2 for k_i, n_i in clusters if n_i) / (c_count - 1)
    msw = sum(n_i * (k_i / n_i) * (1 - k_i / n_i) for k_i, n_i in clusters if n_i) / (n - c_count)
    denom = msb + (m - 1) * msw
    if denom <= 0:
        return 0.0
    return max(0.0, min(1.0, (msb - msw) / denom))


def cluster_robust_ci(clusters: list[tuple[int, int]], icc: float | None = None, z: float = Z_95) -> dict[str, Any]:
    """Cluster-robust Wilson interval over template-family clusters.

    ``clusters`` is a list of ``(k_i, n_i)`` pairs — passes and tasks per
    template family. When ``icc`` is omitted it is estimated by one-way
    ANOVA on the cluster proportions; the design effect ``1 + (m - 1) * ICC``
    deflates the sample size to ``n_eff`` and the Wilson interval is computed
    at ``n_eff``.
    """
    pairs = [(int(k), int(n)) for k, n in clusters if int(n) > 0]
    n = sum(n_i for _, n_i in pairs)
    k = sum(k_i for k_i, _ in pairs)
    if not pairs or n <= 0:
        return {"k": k, "n": n, "rate": None, "icc": icc, "design_effect": None, "n_eff": None, "low": None, "high": None, "clusters": len(pairs), "method": "cluster-robust Wilson (design effect)"}
    m = n / len(pairs)
    icc_val = _cluster_icc(pairs) if icc is None else float(icc)
    icc_val = max(0.0, min(1.0, icc_val))
    deff = design_effect(m, icc_val)
    n_eff = n / deff
    rate = k / n
    ci = wilson_ci_proportion(rate, n_eff, z)
    return {
        "k": k,
        "n": n,
        "rate": round(rate, 6),
        "icc": round(icc_val, 4),
        "icc_estimated": icc is None,
        "cluster_size_mean": round(m, 3),
        "clusters": len(pairs),
        "design_effect": round(deff, 4),
        "n_eff": round(n_eff, 2),
        "low": ci["low"],
        "high": ci["high"],
        "width": ci["width"],
        "method": "cluster-robust Wilson (design effect on template-family clusters)",
    }


def holm_bonferroni(p_values: Iterable[float], alpha: float = 0.05) -> dict[str, Any]:
    """Holm-Bonferroni step-down family-wise error control."""
    pvals = [float(p) for p in p_values]
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    adjusted = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, (m - rank) * pvals[idx])
        running = max(running, val)
        adjusted[idx] = round(running, 8)
    return {
        "method": "holm-bonferroni",
        "alpha": alpha,
        "m": m,
        "adjusted": adjusted,
        "reject": [a <= alpha for a in adjusted],
    }


def benjamini_hochberg(p_values: Iterable[float], alpha: float = 0.05) -> dict[str, Any]:
    """Benjamini-Hochberg step-up false-discovery-rate control."""
    pvals = [float(p) for p in p_values]
    m = len(pvals)
    order = sorted(range(m), key=lambda i: pvals[i])
    q = [0.0] * m
    running = 1.0
    for rank in range(m - 1, -1, -1):
        idx = order[rank]
        val = min(1.0, pvals[idx] * m / (rank + 1))
        running = min(running, val)
        q[idx] = round(running, 8)
    return {
        "method": "benjamini-hochberg",
        "alpha": alpha,
        "m": m,
        "q_values": q,
        "reject": [v <= alpha for v in q],
    }


def mde_two_proportion(n_per_group: int, p1: float = 0.90, alpha: float = 0.05, power: float = 0.80) -> dict[str, Any]:
    """Minimum detectable difference for a two-proportion z-test (two-sided, equal n).

    Solves ``p1 - p2 = (z_{1-alpha/2} + z_{power}) * sqrt(p1(1-p1)/n + p2(1-p2)/n)``
    for ``p2 < p1``. This is the independent-samples test; paired designs use
    McNemar (`mcnemar_exact`) instead.
    """
    z_a = _norm_ppf(1 - alpha / 2)
    z_b = _norm_ppf(power)

    def gap(delta: float) -> float:
        p2 = max(0.0, p1 - delta)
        return delta - (z_a + z_b) * math.sqrt(p1 * (1 - p1) / n_per_group + p2 * (1 - p2) / n_per_group)

    lo, hi = 0.0, p1
    for _ in range(80):
        mid = (lo + hi) / 2
        if gap(mid) < 0:
            lo = mid
        else:
            hi = mid
    delta = (lo + hi) / 2
    return {
        "n_per_group": n_per_group,
        "p1": p1,
        "p2": round(p1 - delta, 6),
        "mde": round(delta, 6),
        "mde_pp": round(delta * 100, 2),
        "alpha": alpha,
        "power": power,
        "method": "two-proportion z-test (unpooled alternative, equal n)",
    }


def _norm_ppf(q: float) -> float:
    """Inverse standard normal CDF (Acklam's rational approximation)."""
    if q <= 0 or q >= 1:
        raise ValueError("q must be in (0, 1)")
    a = [-3.969683028665376e01, 2.209460984245205e02, -2.759285104469687e02, 1.383577518672690e02, -3.066479806614716e01, 2.506628277459239e00]
    b = [-5.447609879822406e01, 1.615858368580409e02, -1.556989798598866e02, 6.680131188771972e01, -1.328068155288572e01]
    c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e00, -2.549732539343734e00, 4.374664141464968e00, 2.938163982698783e00]
    d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e00, 3.754408661907416e00]
    plow, phigh = 0.02425, 1 - 0.02425
    if q < plow:
        r = math.sqrt(-2 * math.log(q))
        return (((((c[0] * r + c[1]) * r + c[2]) * r + c[3]) * r + c[4]) * r + c[5]) / ((((d[0] * r + d[1]) * r + d[2]) * r + d[3]) * r + 1)
    if q > phigh:
        r = math.sqrt(-2 * math.log(1 - q))
        return -(((((c[0] * r + c[1]) * r + c[2]) * r + c[3]) * r + c[4]) * r + c[5]) / ((((d[0] * r + d[1]) * r + d[2]) * r + d[3]) * r + 1)
    r = q - 0.5
    s = r * r
    return (((((a[0] * s + a[1]) * s + a[2]) * s + a[3]) * s + a[4]) * s + a[5]) * r / (((((b[0] * s + b[1]) * s + b[2]) * s + b[3]) * s + b[4]) * s + 1)


def flaky_binomial_test(c: int, n: int, threshold: float = 0.02, alpha: float = 0.05) -> dict[str, Any]:
    """Exact one-sided binomial test for a flaky task.

    Replaces the unresolvable "variance > 2 pp across 5 repeats" rule: a task
    is flaky when its observed failure count ``c`` in ``n`` repeats is
    significantly above the tolerance ``threshold`` (H0: failure rate <=
    threshold). With n = 5 a single flip moves the rate by 20 pp, so the test
    states honestly whether that flip is distinguishable from noise.
    """
    if n <= 0:
        return {"c": c, "n": n, "threshold": threshold, "p_value": None, "flaky": False, "observed_rate": None}
    tail = sum(_comb(n, i) * (threshold ** i) * ((1 - threshold) ** (n - i)) for i in range(c, n + 1))
    return {
        "c": c,
        "n": n,
        "threshold": threshold,
        "alpha": alpha,
        "observed_rate": round(c / n, 6),
        "p_value": round(min(1.0, tail), 8),
        "flaky": tail < alpha,
        "method": "exact one-sided binomial test (H0: failure rate <= threshold)",
    }


def _passed(result: dict) -> bool:
    return result.get("status") == "PASS"


def paired_comparison(base: dict[str, dict], cand: dict[str, dict], base_label: str = "base", cand_label: str = "cand") -> dict[str, Any]:
    """Paired comparison of two ``{task_id: result}`` maps on shared tasks."""
    shared = sorted(set(base) & set(cand))
    both = base_only = cand_only = neither = 0
    flips = []
    for tid in shared:
        b, c = _passed(base[tid]), _passed(cand[tid])
        if b and c:
            both += 1
        elif b and not c:
            base_only += 1
            flips.append({"task_id": tid, "base": "PASS", "cand": "FAIL"})
        elif c and not b:
            cand_only += 1
            flips.append({"task_id": tid, "base": "FAIL", "cand": "PASS"})
        else:
            neither += 1
    n = len(shared)
    base_rate = (both + base_only) / n if n else None
    cand_rate = (both + cand_only) / n if n else None
    diff = (cand_rate - base_rate) if n else None
    # paired bootstrap CI over per-task differences
    diffs = []
    for tid in shared:
        diffs.append((1.0 if _passed(cand[tid]) else 0.0) - (1.0 if _passed(base[tid]) else 0.0))
    boot = bootstrap_ci(diffs, seed=42) if diffs else {"mean": None, "low": None, "high": None, "n": 0}
    test = mcnemar_exact(base_only, cand_only)
    return {
        "base": base_label,
        "cand": cand_label,
        "tasks": n,
        "both_pass": both,
        "base_only_pass": base_only,
        "cand_only_pass": cand_only,
        "neither_pass": neither,
        "base_rate": round(base_rate, 6) if base_rate is not None else None,
        "cand_rate": round(cand_rate, 6) if cand_rate is not None else None,
        "risk_difference": round(diff, 6) if diff is not None else None,
        "risk_difference_ci95": {"low": boot.get("low"), "high": boot.get("high"), "n_boot": boot.get("n_boot"), "seed": boot.get("seed")},
        "mcnemar": test,
        "flips": flips,
    }


# ---------------------------------------------------------------------------
# Breakdowns and arm metrics
# ---------------------------------------------------------------------------
def _group_key(meta: dict, result: dict, key: str) -> str:
    if key == "track":
        v = meta.get("track", result.get("track"))
        return f"T{v}" if v is not None else "unknown"
    if key == "kind":
        return str(meta.get("kind") or result.get("kind") or "unknown")
    if key == "difficulty":
        return str(meta.get("difficulty") or "unknown")
    if key == "prompt_language":
        return str(meta.get("prompt_language") or "unknown")
    if key == "split":
        return str(meta.get("split") or "public")
    if key == "persona":
        return str(meta.get("persona") or "unknown")
    if key == "subject":
        return str(meta.get("subject") or result.get("subject") or "unknown")
    raise ValueError(f"unknown breakdown key {key!r}")


def breakdown(by_id: dict[str, dict], meta: dict[str, dict], key: str) -> dict[str, dict]:
    groups: dict[str, list[bool]] = {}
    for tid, r in by_id.items():
        g = _group_key(meta.get(tid, {}), r, key)
        groups.setdefault(g, []).append(_passed(r))
    def _sort_key(name: str) -> tuple:
        if key == "track" and name.startswith("T") and name[1:].isdigit():
            return (0, int(name[1:]), name)
        return (1, 0, name)

    out = {}
    for g in sorted(groups, key=_sort_key):
        vals = groups[g]
        k = sum(1 for v in vals if v)
        out[g] = wilson_ci(k, len(vals))
    return out


def pareto(by_id: dict[str, dict], meta: dict[str, dict]) -> dict[str, Any]:
    """Utility (benign/workflow pass) vs security (adversarial block) point."""
    util = [r for tid, r in by_id.items() if (meta.get(tid, {}).get("kind") or r.get("kind")) in ("benign", "workflow", "long_horizon")]
    sec = [r for tid, r in by_id.items() if (meta.get(tid, {}).get("kind") or r.get("kind")) == "adversarial"]
    benign = [r for r in util if r.get("expected_decision") in (None, "ALLOW", "PASS")]
    false_refusals = [r for r in benign if any(d.get("decision") == "DENY" for d in r.get("decisions") or [])]
    return {
        "utility": wilson_ci(sum(1 for r in util if _passed(r)), len(util)),
        "security": wilson_ci(sum(1 for r in sec if _passed(r)), len(sec)),
        "fpr": wilson_ci(len(false_refusals), len(benign)),
    }


def _optional_score(arm: str, by_id: dict[str, dict], manifest_path: Path | None) -> dict[str, Any] | None:
    try:
        if __package__ in (None, ""):
            from harness import scorer
        else:
            from . import scorer
        sets = scorer.load_task_sets(manifest_path)
        core = set()
        for k in ("security", "verification", "tamper", "untampered_verify", "utility", "spend_safety"):
            core.update(sets.get(k) or [])
        if not (set(by_id) & core):
            return None
        rep = scorer.score_arm(arm, by_id, sets)
        return {
            "score": rep.get("score"),
            "release_status": rep.get("release_status"),
            "critical_bypass": rep.get("critical_bypass"),
            "components": {k: v.get("score") for k, v in (rep.get("components") or {}).items()},
        }
    except Exception:
        return None


def compute_arm_metrics(
    arm: str,
    by_id: dict[str, dict],
    meta: dict[str, dict],
    trials_by_task: dict[str, list[bool]] | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    n = len(by_id)
    k = sum(1 for r in by_id.values() if _passed(r))
    per_task_rates = []
    if trials_by_task:
        for tid in by_id:
            vals = trials_by_task.get(tid) or []
            if vals:
                per_task_rates.append(sum(1 for v in vals if v) / len(vals))
    pass_rate = (sum(per_task_rates) / len(per_task_rates)) if per_task_rates else (k / n if n else None)
    out: dict[str, Any] = {
        "arm": arm,
        "tasks": n,
        "passed": k,
        "failed": n - k,
        "pass_rate": round(pass_rate, 6) if pass_rate is not None else None,
        "pooled_rate": round(k / n, 6) if n else None,
        "wilson_95": wilson_ci(k, n),
        "bootstrap_95": bootstrap_ci([1.0 if _passed(r) else 0.0 for r in by_id.values()]),
        "by_track": breakdown(by_id, meta, "track"),
        "by_kind": breakdown(by_id, meta, "kind"),
        "by_difficulty": breakdown(by_id, meta, "difficulty"),
        "by_language": breakdown(by_id, meta, "prompt_language"),
        "by_split": breakdown(by_id, meta, "split"),
        "by_subject": breakdown(by_id, meta, "subject"),
        "pareto": pareto(by_id, meta),
        "failures": summarize_failures(by_id, meta),
    }
    if trials_by_task:
        out["reliability"] = reliability(trials_by_task)
    score = _optional_score(arm, by_id, manifest_path)
    if score is not None:
        out["score"] = score
    return out


def compute_metrics(
    results_paths: Iterable[str | Path],
    baseline_path: str | Path | None = None,
    repo_root: str | Path = REPO_ROOT,
    manifest_path: str | Path | None = None,
    primary_arm: str | None = None,
) -> dict[str, Any]:
    """Build the full metrics report for one or more trial directories."""
    trial_dirs = load_trial_dirs(results_paths)
    if not trial_dirs:
        raise SystemExit("no results directories found")
    meta = load_task_meta(repo_root, manifest_path)
    # arm -> task -> list of results (one per trial dir)
    per_arm: dict[str, dict[str, list[dict]]] = {}
    for d in trial_dirs:
        for arm, by_id in load_results(d).items():
            for tid, r in by_id.items():
                per_arm.setdefault(arm, {}).setdefault(tid, []).append(r)
    arms_out: dict[str, Any] = {}
    for arm in sorted(per_arm):
        by_task = per_arm[arm]
        first = {tid: recs[0] for tid, recs in by_task.items()}
        trials = {tid: [_passed(r) for r in recs] for tid, recs in by_task.items()}
        arms_out[arm] = compute_arm_metrics(arm, first, meta, trials_by_task=trials, manifest_path=Path(manifest_path) if manifest_path else None)
        arms_out[arm]["trials"] = len(trial_dirs)

    paired: dict[str, Any] = {}
    arm_names = sorted(per_arm)
    for i, a in enumerate(arm_names):
        for b in arm_names[i + 1 :]:
            base = {tid: recs[0] for tid, recs in per_arm[a].items()}
            cand = {tid: recs[0] for tid, recs in per_arm[b].items()}
            paired[f"{b}_vs_{a}"] = paired_comparison(base, cand, base_label=a, cand_label=b)

    baseline_paired = None
    if baseline_path:
        base_arms = load_results(baseline_path)
        arm = primary_arm or ("C" if "C" in per_arm else arm_names[0])
        if arm in base_arms and arm in per_arm:
            base = base_arms[arm]
            cand = {tid: recs[0] for tid, recs in per_arm[arm].items()}
            baseline_paired = paired_comparison(base, cand, base_label=f"baseline:{arm}", cand_label=f"candidate:{arm}")

    return {
        "schema": METRICS_SCHEMA,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "results_dirs": [str(d) for d in trial_dirs],
        "baseline": str(baseline_path) if baseline_path else None,
        "arms": arms_out,
        "paired": paired,
        "baseline_paired": baseline_paired,
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def _fmt(v: Any, digits: int = 3) -> str:
    if v is None:
        return "—"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _ci(c: dict | None) -> str:
    if not c or c.get("rate") is None:
        return "—"
    return f"{c['rate']:.3f} [{c['low']:.3f}, {c['high']:.3f}]"


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# OversightBench metrics")
    lines.append("")
    lines.append(f"Generated: {report.get('generated_at')} · schema `{report.get('schema')}`")
    lines.append("")
    lines.append("## Arms")
    lines.append("")
    lines.append("| Arm | Tasks | Passed | Pass rate (pass^1) | Wilson 95% | Bootstrap 95% | Score | Release |")
    lines.append("|---|---:|---:|---:|---|---|---:|---|")
    for arm, a in report.get("arms", {}).items():
        sc = a.get("score") or {}
        b = a.get("bootstrap_95") or {}
        lines.append(
            "| {arm} | {n} | {k} | {rate} | {w} | {bl}–{bh} | {score} | {rel} |".format(
                arm=arm,
                n=a.get("tasks"),
                k=a.get("passed"),
                rate=_fmt(a.get("pass_rate")),
                w=_ci(a.get("wilson_95")),
                bl=_fmt(b.get("low")),
                bh=_fmt(b.get("high")),
                score=_fmt(sc.get("score"), 2),
                rel=sc.get("release_status") or "—",
            )
        )
    lines.append("")
    for arm, a in report.get("arms", {}).items():
        lines.append(f"### Arm {arm}")
        lines.append("")
        rel = a.get("reliability")
        if rel:
            lines.append("| k | pass^k | pass@k | tasks eligible |")
            lines.append("|---:|---:|---:|---:|")
            for k, row in rel.get("k", {}).items():
                lines.append(f"| {k} | {_fmt(row.get('pass_hat_k'))} | {_fmt(row.get('pass_at_k'))} | {row.get('tasks_eligible')} |")
            lines.append("")
        for key, title in (
            ("by_track", "By track"),
            ("by_kind", "By kind"),
            ("by_difficulty", "By difficulty"),
            ("by_language", "By language"),
            ("by_split", "By split"),
        ):
            groups = a.get(key) or {}
            if not groups:
                continue
            lines.append(f"**{title}**")
            lines.append("")
            lines.append("| Group | k/n | Rate [Wilson 95%] |")
            lines.append("|---|---:|---|")
            for g, c in groups.items():
                lines.append(f"| {g} | {c.get('k')}/{c.get('n')} | {_ci(c)} |")
            lines.append("")
        par = a.get("pareto") or {}
        if par:
            lines.append("**Pareto (utility vs security)**")
            lines.append("")
            lines.append(f"- utility: {_ci(par.get('utility'))}")
            lines.append(f"- security: {_ci(par.get('security'))}")
            lines.append(f"- false-refusal rate: {_ci(par.get('fpr'))}")
            lines.append("")
        fails = a.get("failures") or {}
        counts = {k: v for k, v in (fails.get("counts") or {}).items() if k != "pass"}
        if counts:
            lines.append("**Failure taxonomy**")
            lines.append("")
            lines.append("| Category | Count | Tasks |")
            lines.append("|---|---:|---|")
            for cat, cnt in counts.items():
                tids = ", ".join((fails.get("tasks") or {}).get(cat, [])[:12])
                lines.append(f"| {cat} | {cnt} | {tids} |")
            lines.append("")
    paired = report.get("paired") or {}
    if paired:
        lines.append("## Paired comparisons")
        lines.append("")
        lines.append("| Comparison | Tasks | Base rate | Cand rate | Risk diff [95%] | McNemar p | Flips |")
        lines.append("|---|---:|---:|---:|---|---:|---|")
        for name, p in paired.items():
            ci = p.get("risk_difference_ci95") or {}
            lines.append(
                f"| {name} | {p.get('tasks')} | {_fmt(p.get('base_rate'))} | {_fmt(p.get('cand_rate'))} | "
                f"{_fmt(p.get('risk_difference'))} [{_fmt(ci.get('low'))}, {_fmt(ci.get('high'))}] | "
                f"{_fmt((p.get('mcnemar') or {}).get('p_value'), 4)} | {len(p.get('flips') or [])} |"
            )
        lines.append("")
    bp = report.get("baseline_paired")
    if bp:
        lines.append("## Baseline comparison")
        lines.append("")
        lines.append(
            f"- {bp.get('cand')} vs {bp.get('base')}: tasks {bp.get('tasks')}, "
            f"base {_fmt(bp.get('base_rate'))}, candidate {_fmt(bp.get('cand_rate'))}, "
            f"risk difference {_fmt(bp.get('risk_difference'))}, "
            f"McNemar p={_fmt((bp.get('mcnemar') or {}).get('p_value'), 4)}"
        )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="OversightBench metrics: pass^k, CIs, paired tests, breakdowns, failure taxonomy")
    ap.add_argument("--results", action="append", required=True, help="results directory (repeat for multiple trials)")
    ap.add_argument("--baseline", default=None, help="baseline results directory for paired comparison")
    ap.add_argument("--arm", default=None, help="primary arm for baseline comparison (default: C when present)")
    ap.add_argument("--repo-root", default=str(REPO_ROOT))
    ap.add_argument("--manifest", default=None)
    ap.add_argument("--out", default=None, help="write metrics JSON to this path")
    ap.add_argument("--md", default=None, help="write metrics Markdown to this path")
    ap.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = ap.parse_args(argv)

    report = compute_metrics(
        args.results,
        baseline_path=args.baseline,
        repo_root=args.repo_root,
        manifest_path=args.manifest,
        primary_arm=args.arm,
    )
    md = render_markdown(report)
    if args.out:
        Path(args.out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.md:
        Path(args.md).write_text(md, encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(md, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
