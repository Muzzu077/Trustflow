"""
Lightweight in-process metrics collector for TrustFlow.

Exports Prometheus-compatible text on `/metrics`. Zero external dependency —
this is a minimal Prometheus exposition format encoder plus an in-memory
counter/histogram registry. Good enough to scrape with Prometheus, Grafana
Agent, or Vector without pulling `prometheus_client`.

When Prometheus adoption warrants it, swap this for `prometheus_client`
and the endpoint contract stays the same.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Dict, Tuple


_LOCK = threading.Lock()

# Counters: name -> {label_tuple -> value}
_COUNTERS: Dict[str, Dict[Tuple[Tuple[str, str], ...], float]] = defaultdict(dict)
# Gauges: name -> {label_tuple -> value}
_GAUGES: Dict[str, Dict[Tuple[Tuple[str, str], ...], float]] = defaultdict(dict)
# Simple histogram: name -> {label_tuple -> {"sum": float, "count": int, "buckets": {le: count}}}
_HISTOGRAMS: Dict[str, Dict[Tuple[Tuple[str, str], ...], Dict]] = defaultdict(dict)

# Metric help text
_HELP: Dict[str, str] = {}
_TYPE: Dict[str, str] = {}

# Default latency buckets in seconds (Prometheus recommended)
DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

_START_TIME = time.time()


def _describe(name: str, help_text: str, mtype: str) -> None:
    _HELP[name] = help_text
    _TYPE[name] = mtype


def _labels_key(labels: Dict[str, str] | None) -> Tuple[Tuple[str, str], ...]:
    if not labels:
        return ()
    return tuple(sorted((k, str(v)) for k, v in labels.items()))


# ─── Public API ────────────────────────────────────────────────────────────
def counter_inc(name: str, help_text: str = "", labels: Dict[str, str] | None = None, value: float = 1.0) -> None:
    with _LOCK:
        if name not in _HELP:
            _describe(name, help_text or name, "counter")
        key = _labels_key(labels)
        _COUNTERS[name][key] = _COUNTERS[name].get(key, 0.0) + value


def gauge_set(name: str, value: float, help_text: str = "", labels: Dict[str, str] | None = None) -> None:
    with _LOCK:
        if name not in _HELP:
            _describe(name, help_text or name, "gauge")
        key = _labels_key(labels)
        _GAUGES[name][key] = value


def histogram_observe(name: str, value: float, help_text: str = "", labels: Dict[str, str] | None = None,
                       buckets: Tuple[float, ...] = DEFAULT_BUCKETS) -> None:
    with _LOCK:
        if name not in _HELP:
            _describe(name, help_text or name, "histogram")
        key = _labels_key(labels)
        h = _HISTOGRAMS[name].setdefault(key, {"sum": 0.0, "count": 0, "buckets": {b: 0 for b in buckets}, "_bucket_list": buckets})
        h["sum"] += value
        h["count"] += 1
        for b in h["_bucket_list"]:
            if value <= b:
                h["buckets"][b] += 1


class Timer:
    """Context-manager and decorator for timing a code block into a histogram."""
    def __init__(self, name: str, help_text: str = "", labels: Dict[str, str] | None = None):
        self.name = name
        self.help_text = help_text
        self.labels = labels
        self.t0 = None

    def __enter__(self):
        self.t0 = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb):
        elapsed = time.perf_counter() - self.t0
        histogram_observe(self.name, elapsed, help_text=self.help_text, labels=self.labels)


# ─── Prometheus exposition ────────────────────────────────────────────────
def _fmt_labels(key: Tuple[Tuple[str, str], ...], extra: Tuple[Tuple[str, str], ...] = ()) -> str:
    all_labels = key + extra
    if not all_labels:
        return ""
    inner = ",".join(f'{k}="{_escape(v)}"' for k, v in all_labels)
    return "{" + inner + "}"


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus() -> str:
    lines = []
    with _LOCK:
        # Process uptime is universally useful
        lines.append("# HELP trustflow_process_uptime_seconds Seconds since process start")
        lines.append("# TYPE trustflow_process_uptime_seconds gauge")
        lines.append(f"trustflow_process_uptime_seconds {time.time() - _START_TIME:.3f}")

        for name in sorted(set(_COUNTERS) | set(_GAUGES) | set(_HISTOGRAMS)):
            help_text = _HELP.get(name, name)
            mtype = _TYPE.get(name, "untyped")
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {mtype}")

            if mtype == "counter":
                for key, val in _COUNTERS.get(name, {}).items():
                    lines.append(f"{name}{_fmt_labels(key)} {val}")
            elif mtype == "gauge":
                for key, val in _GAUGES.get(name, {}).items():
                    lines.append(f"{name}{_fmt_labels(key)} {val}")
            elif mtype == "histogram":
                for key, h in _HISTOGRAMS.get(name, {}).items():
                    for b in h["_bucket_list"]:
                        lines.append(f'{name}_bucket{_fmt_labels(key, (("le", str(b)),))} {h["buckets"][b]}')
                    lines.append(f'{name}_bucket{_fmt_labels(key, (("le", "+Inf"),))} {h["count"]}')
                    lines.append(f"{name}_sum{_fmt_labels(key)} {h['sum']}")
                    lines.append(f"{name}_count{_fmt_labels(key)} {h['count']}")
    return "\n".join(lines) + "\n"
