"""Local heuristic anomaly detection for NetPulse AI.

This is a *local heuristic*, not a hosted AI model: it compares each
latency sample against the baseline mean and standard deviation of the
batch and flags samples whose z-score exceeds the threshold. No API
key, network call, or external model is involved. An optional
``OPENAI_API_KEY`` hook is mentioned in ``.env.example`` / README only
as a future extension — it is never required.
"""

from __future__ import annotations

import statistics

DEFAULT_THRESHOLD = 2.0


def detect_anomalies(samples: list[float], threshold: float = DEFAULT_THRESHOLD) -> dict:
    """Flag latency outliers in ``samples`` using mean + z-score.

    Returns ``{mean_ms, std_ms, anomalies: [{index, value, z_score}]}``
    where an anomaly is any sample with ``|z| >= threshold`` (default 2).
    The batch is the whole population, so ``std`` is the population
    std (``statistics.pstdev``). Z-scores are rounded to 3 decimals
    before the comparison, so a boundary value counts as anomalous
    (e.g. 95.0 in [12.1, 11.8, 12.5, 95.0, 12.0] scores z = 2.0).
    With < 2 samples, or zero variance, nothing is anomalous.
    """
    values = [float(s) for s in samples]
    if not values:
        return {"mean_ms": 0.0, "std_ms": 0.0, "anomalies": []}
    mean = statistics.mean(values)
    std = statistics.pstdev(values) if len(values) > 1 else 0.0
    anomalies = []
    if std > 0:
        for idx, value in enumerate(values):
            z = round((value - mean) / std, 3)
            if abs(z) >= threshold:
                anomalies.append({
                    "index": idx,
                    "value": value,
                    "z_score": z,
                })
    return {
        "mean_ms": round(mean, 3),
        "std_ms": round(std, 3),
        "anomalies": anomalies,
    }
