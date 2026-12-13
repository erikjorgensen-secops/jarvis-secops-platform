"""Jarvis Native C2 Beaconing, Jitter (FFT), Long Connections & DNS Tunneling Engine.

Implements a RITA v5-inspired statistical and signal-processing hunt engine natively
inside Jarvis SecOps using pure Python stdlib (zero heavy scientific dependencies):

Telemetry Sources (graceful multi-source fusion):
  1. `logs-network.netflow-*` : UniFi UDR NetFlow/IPFIX (all LAN + IoT devices, bytes, duration)
  2. `winlogbeat-*`           : Windows Sysmon EID 3 (NetworkConnect) & EID 22 (DNSEvent)
  3. `auditbeat-*`            : Linux/Proxmox kernel `system.socket` flows
  4. `logs-network.dns-*`     : Phase 2 Central DNS LXC plug-and-play hook

Core Algorithms:
  - RITA Interval Consistency : Bowley Skewness + Relative MADM on inter-arrival deltas
  - Jitter Recovery           : Radix-2 Cooley-Tukey FFT Power Spectral Density (SNR) + CV
  - Data Size & Exfil Ratio   : Bowley/MADM payload uniformity + outbound exfil ratio & baseline surge
  - Continuity & Histogram    : Active-hour span & bucket uniformity (filters short browsing bursts)
  - Long Connections          : Persistent reverse shells / tunnels by single & cumulative 24h duration
  - DNS Tunneling / Exfil     : Unique subdomain cardinality, Shannon entropy, label length,
                                TXT/NULL/CNAME ratio, and RITA's "No Direct Connection" modifier
  - Strobes                   : High-frequency rapid check-ins (>= 1000 conn/hr)
  - False-Positive Controls   : 30-day rolling baseline (`first_seen`, `host_prevalence`,
                                `baseline_bytes_out`), scoped `(process/host, dest)` allowlist,
                                endpoint process attribution pivot, Threat Intel match, Night-Mode
                                off-hours boost, and optional local Ollama AI triage.
"""

from __future__ import annotations

import cmath
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
import ipaddress
import json
import logging
import math
from pathlib import Path
import statistics
import uuid
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from src.client import ElasticClientManager
from src.threat_intel import INTERNAL_PRIVATE_NETWORKS, KNOWN_INTERNAL_ASSETS

logger = logging.getLogger("jarvis-beacon-hunter")

BEACON_FINDINGS_INDEX = "logs-analytics.beacons-default"
BEACON_BASELINES_INDEX = "logs-analytics.beacon_baselines-default"
DETECTIONS_INDEX = "logs-soar.detections-default"
THREAT_INTEL_INDEX = "logs-threat_intel.indicators-*"

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parent.parent / "config" / "beacon_allowlist.json"

# Multi-part public suffixes for lightweight eTLD+1 extraction without external deps
MULTI_PART_TLDS: Set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.mx", "com.cn",
    "co.in", "co.za", "co.kr", "com.tw", "com.sg", "com.hk", "eu.org",
}

# Processes / paths that strongly raise C2 suspicion when exhibiting periodic outbound traffic
SUSPICIOUS_PROCESS_NAMES: Set[str] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe",
    "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "wget.exe", "nc.exe", "ncat.exe", "socat", "python.exe", "python3",
    "bash", "sh", "perl", "ruby",
}
SUSPICIOUS_PATH_FRAGMENTS: Tuple[str, ...] = (
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\programdata\\",
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
)


# ==============================================================================
# Pure-Python Statistical & Signal Processing Primitives
# ==============================================================================

def is_private_or_special_ip(ip_str: str) -> bool:
    """Return True if ip_str is RFC 1918 LAN, loopback, link-local, multicast, unspecified, or invalid."""
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        return any(addr in net for net in INTERNAL_PRIVATE_NETWORKS)
    except ValueError:
        return True


def extract_registered_domain(fqdn: str) -> Tuple[str, str]:
    """Split an FQDN into (subdomain_prefix, registered_etld_plus_1).

    Example: 'a8f9c2d1.sub.evil.co.uk' -> ('a8f9c2d1.sub', 'evil.co.uk')
    """
    clean = (fqdn or "").strip().lower().rstrip(".")
    if not clean or "." not in clean:
        return ("", clean)
    parts = clean.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_TLDS:
        reg = ".".join(parts[-3:])
        sub = ".".join(parts[:-3])
        return (sub, reg)
    reg = ".".join(parts[-2:])
    sub = ".".join(parts[:-2])
    return (sub, reg)


def compute_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    freq: Dict[str, int] = defaultdict(int)
    for ch in text:
        freq[ch] += 1
    n = len(text)
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in freq.values())


def percentile_linear(sorted_vals: Sequence[float], p: float) -> float:
    """Linear-interpolated percentile (0.0 <= p <= 1.0) on a pre-sorted sequence."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    idx = p * (n - 1)
    lo = int(math.floor(idx))
    hi = min(lo + 1, n - 1)
    frac = idx - lo
    return float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac


def compute_bowley_madm(values: Sequence[float], max_rel_madm: float = 0.50) -> Dict[str, float]:
    """Compute RITA-style Bowley Skewness and Relative MADM consistency score in [0, 1].

    Uses relative MADM (MADM / median) so both fast (15s) and slow (15m) beacons
    are scored fairly without arbitrary fixed-second cutoffs.
    """
    if len(values) < 3:
        return {
            "score": 0.0,
            "skew": 1.0,
            "skew_score": 0.0,
            "madm": 0.0,
            "rel_madm": 1.0,
            "madm_score": 0.0,
            "median": float(values[0]) if values else 0.0,
            "q1": 0.0,
            "q3": 0.0,
        }

    s = sorted(float(v) for v in values)
    q1 = percentile_linear(s, 0.25)
    q2 = percentile_linear(s, 0.50)
    q3 = percentile_linear(s, 0.75)
    iqr = q3 - q1

    if iqr <= 1e-9:
        skew = 0.0
    else:
        skew = abs((q1 + q3 - 2.0 * q2) / iqr)
        skew = min(1.0, skew)

    skew_score = max(0.0, 1.0 - skew)

    abs_devs = sorted(abs(v - q2) for v in s)
    madm = percentile_linear(abs_devs, 0.50)
    denom = max(abs(q2), 1.0)
    rel_madm = madm / denom
    madm_score = max(0.0, min(1.0, 1.0 - (rel_madm / max(max_rel_madm, 1e-6))))

    composite = 0.45 * skew_score + 0.55 * madm_score
    return {
        "score": round(composite, 4),
        "skew": round(skew, 4),
        "skew_score": round(skew_score, 4),
        "madm": round(madm, 4),
        "rel_madm": round(rel_madm, 4),
        "madm_score": round(madm_score, 4),
        "median": round(q2, 4),
        "q1": round(q1, 4),
        "q3": round(q3, 4),
    }


def _radix2_fft(signal: List[complex]) -> List[complex]:
    """Iterative Cooley-Tukey Radix-2 FFT (length must be a power of 2)."""
    n = len(signal)
    if n <= 1:
        return list(signal)

    # Bit-reversal permutation
    out = list(signal)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            out[i], out[j] = out[j], out[i]

    length = 2
    while length <= n:
        ang = -2.0 * math.pi / length
        wlen = complex(math.cos(ang), math.sin(ang))
        half = length // 2
        for start in range(0, n, length):
            w = 1.0 + 0.0j
            for k in range(half):
                u = out[start + k]
                v = out[start + k + half] * w
                out[start + k] = u + v
                out[start + k + half] = u - v
                w *= wlen
        length <<= 1
    return out


def compute_fft_jitter_score(timestamps_sec: Sequence[float]) -> Dict[str, float]:
    """Detect periodic beacons even under 20-40% random jitter via CV + matched-filter FFT.

    Algorithm:
      1. Compute inter-arrival deltas, mean, stdev, and Coefficient of Variation (CV = sigma/mu).
      2. Resample timestamps onto a power-of-2 uniform grid (64..2048 bins) with a Gaussian
         smoothing kernel scaled to jitter width so jittered pulse trains retain strong
         fundamental frequency energy instead of smearing into flat broadband noise.
      3. Apply Hann window, run Radix-2 FFT, and compute Peak-to-Mean Power Spectral Density
         (SNR) for non-DC frequencies.
    """
    if len(timestamps_sec) < 5:
        return {
            "score": 0.0,
            "cv": 1.0,
            "cv_score": 0.0,
            "fft_snr": 0.0,
            "fft_score": 0.0,
            "dominant_period_sec": 0.0,
            "mean_interval_sec": 0.0,
        }

    ts = sorted(float(t) for t in timestamps_sec)
    deltas = [ts[i + 1] - ts[i] for i in range(len(ts) - 1) if ts[i + 1] > ts[i]]
    if len(deltas) < 4:
        return {
            "score": 0.0,
            "cv": 1.0,
            "cv_score": 0.0,
            "fft_snr": 0.0,
            "fft_score": 0.0,
            "dominant_period_sec": 0.0,
            "mean_interval_sec": 0.0,
        }

    mean_dt = statistics.mean(deltas)
    med_dt = statistics.median(deltas)
    stdev_dt = statistics.stdev(deltas) if len(deltas) > 1 else 0.0
    cv = stdev_dt / max(mean_dt, 1e-6)

    # CV score: strict=0.0 -> 1.0; 30% uniform jitter (CV~0.173) -> 0.71; human bursty (CV>=0.75) -> 0.0
    cv_score = max(0.0, min(1.0, 1.0 - (cv / 0.65)))

    span = ts[-1] - ts[0]
    if span <= 0 or mean_dt <= 0:
        return {
            "score": round(cv_score * 0.5, 4),
            "cv": round(cv, 4),
            "cv_score": round(cv_score, 4),
            "fft_snr": 0.0,
            "fft_score": 0.0,
            "dominant_period_sec": round(mean_dt, 2),
            "mean_interval_sec": round(mean_dt, 2),
        }

    # Choose power-of-2 grid size targeting ~8 bins per average beacon interval, bounded [128, 2048]
    desired_bins = int(max(128, min(2048, (span / max(mean_dt, 1.0)) * 8.0)))
    grid_n = 1
    while grid_n < desired_bins and grid_n < 2048:
        grid_n <<= 1
    bin_sec = span / grid_n

    # Bin timestamps with matched Gaussian smoothing proportional to observed jitter
    bins = [0.0] * grid_n
    sigma_bins = max(0.8, min(4.0, (stdev_dt / max(bin_sec, 1e-6)) * 0.5 + 0.8))
    radius = max(1, int(math.ceil(sigma_bins * 2.0)))
    t0 = ts[0]
    for t in ts:
        center = int(min(grid_n - 1, max(0, (t - t0) / max(bin_sec, 1e-6))))
        for offset in range(-radius, radius + 1):
            idx = center + offset
            if 0 <= idx < grid_n:
                weight = math.exp(-0.5 * (offset / sigma_bins) ** 2)
                bins[idx] += weight

    # Remove DC component and apply Hann window to reduce spectral leakage
    mean_bin = sum(bins) / grid_n
    windowed: List[complex] = []
    for i, val in enumerate(bins):
        hann = 0.5 * (1.0 - math.cos(2.0 * math.pi * i / (grid_n - 1)))
        windowed.append(complex((val - mean_bin) * hann, 0.0))

    spectrum = _radix2_fft(windowed)
    half_n = grid_n // 2
    # Ignore DC (0) and ultra-low 1-3 cycle macro-envelope drift bins that fire on short active sessions
    min_k = 4 if half_n > 8 else 2
    powers = [(k, (spectrum[k].real ** 2 + spectrum[k].imag ** 2)) for k in range(min_k, half_n)]
    if not powers:
        fft_snr = 0.0
        dominant_period = mean_dt
    else:
        mean_power = sum(p for _, p in powers) / len(powers)
        peak_k, peak_power = max(powers, key=lambda item: item[1])
        fft_snr = peak_power / max(mean_power, 1e-12)
        dominant_period = (grid_n * bin_sec) / peak_k

    # Normalize FFT SNR: broadband random noise ~3-6, periodic/jittered beacons ~10-80+
    fft_score = max(0.0, min(1.0, (fft_snr - 4.0) / 14.0))

    # Require dominant FFT period to align harmonically with either mean or median cadence;
    # otherwise strongly dampen macro-envelope leakage so organic interactive bursts stay INFO.
    def _is_aligned(ref_dt: float) -> bool:
        ratio = dominant_period / max(ref_dt, 1e-6)
        return (0.45 <= ratio <= 2.2) or (0.20 <= ratio <= 0.55)

    harmonic_aligned = _is_aligned(mean_dt) or _is_aligned(med_dt)
    if not harmonic_aligned:
        fft_score *= 0.20

    combined = 0.55 * cv_score + 0.45 * fft_score
    return {
        "score": round(combined, 4),
        "cv": round(cv, 4),
        "cv_score": round(cv_score, 4),
        "fft_snr": round(fft_snr, 2),
        "fft_score": round(fft_score, 4),
        "dominant_period_sec": round(dominant_period, 2),
        "mean_interval_sec": round(mean_dt, 2),
    }


def compute_span_histogram_score(timestamps_sec: Sequence[float], window_hours: float = 24.0) -> Dict[str, float]:
    """Score temporal persistence and hourly bucket consistency across the observation window.

    Rejects short-lived browsing bursts (e.g., 50 requests in 4 minutes) while rewarding
    steady check-ins sustained across many hours.
    """
    if len(timestamps_sec) < 2:
        return {
            "score": 0.0,
            "span_hours": 0.0,
            "active_hours": 0,
            "coverage_ratio": 0.0,
            "bucket_uniformity": 0.0,
        }

    ts = sorted(float(t) for t in timestamps_sec)
    span_sec = ts[-1] - ts[0]
    span_hours = span_sec / 3600.0
    target_span = max(min(window_hours * 0.5, 12.0), 1.0)
    span_score = min(1.0, span_hours / target_span)

    total_hour_buckets = max(1, int(math.ceil(span_hours)))
    bucket_counts: Dict[int, int] = defaultdict(int)
    t0 = ts[0]
    for t in ts:
        b = int((t - t0) // 3600.0)
        bucket_counts[b] += 1

    active_hours = len(bucket_counts)
    coverage_ratio = min(1.0, active_hours / total_hour_buckets)

    counts = [bucket_counts.get(h, 0) for h in range(total_hour_buckets)]
    if len(counts) >= 3:
        med = statistics.median(counts)
        if med > 0:
            madm = statistics.median(abs(c - med) for c in counts)
            bucket_uniformity = max(0.0, min(1.0, 1.0 - (madm / max(med, 1.0))))
        else:
            bucket_uniformity = 0.0
    else:
        bucket_uniformity = coverage_ratio

    hist_score = 0.50 * span_score + 0.30 * coverage_ratio + 0.20 * bucket_uniformity
    return {
        "score": round(hist_score, 4),
        "span_hours": round(span_hours, 2),
        "active_hours": active_hours,
        "coverage_ratio": round(coverage_ratio, 4),
        "bucket_uniformity": round(bucket_uniformity, 4),
    }


def score_beacon_series(
    timestamps_sec: Sequence[float],
    bytes_out: Optional[Sequence[float]] = None,
    bytes_in: Optional[Sequence[float]] = None,
    window_hours: float = 24.0,
    baseline_bytes_out: Optional[float] = None,
    first_seen_hours_ago: Optional[float] = None,
    host_prevalence: int = 1,
    threat_intel_match: bool = False,
    process_name: Optional[str] = None,
    process_executable: Optional[str] = None,
    is_off_hours_dominant: bool = False,
) -> Dict[str, Any]:
    """Compute the full RITA + FFT composite beacon score and contextual risk modifiers."""
    ts = sorted(float(t) for t in timestamps_sec)
    deltas = [ts[i + 1] - ts[i] for i in range(len(ts) - 1) if ts[i + 1] > ts[i]]

    ts_stats = compute_bowley_madm(deltas, max_rel_madm=0.50)
    fft_stats = compute_fft_jitter_score(ts)
    hist_stats = compute_span_histogram_score(ts, window_hours=window_hours)

    valid_bytes_out = [float(b) for b in (bytes_out or []) if b is not None and b >= 0]
    valid_bytes_in = [float(b) for b in (bytes_in or []) if b is not None and b >= 0]
    has_bytes = len(valid_bytes_out) >= 5 and any(b > 0 for b in valid_bytes_out)

    total_bytes_out = int(sum(valid_bytes_out)) if valid_bytes_out else 0
    total_bytes_in = int(sum(valid_bytes_in)) if valid_bytes_in else 0
    exfil_ratio = (
        total_bytes_out / max(total_bytes_out + total_bytes_in, 1)
        if (total_bytes_out + total_bytes_in) > 0
        else 0.0
    )
    volume_surge_ratio = (
        total_bytes_out / baseline_bytes_out
        if (baseline_bytes_out and baseline_bytes_out > 0 and total_bytes_out > 0)
        else 1.0
    )

    if has_bytes:
        ds_stats = compute_bowley_madm(valid_bytes_out, max_rel_madm=0.45)
        base_score = (
            0.30 * ts_stats["score"]
            + 0.30 * fft_stats["score"]
            + 0.20 * ds_stats["score"]
            + 0.20 * hist_stats["score"]
        )
    else:
        ds_stats = {"score": None, "median": 0.0, "madm": 0.0, "skew": 0.0}
        base_score = (
            0.38 * ts_stats["score"]
            + 0.37 * fft_stats["score"]
            + 0.25 * hist_stats["score"]
        )

    # Contextual Risk Modifiers
    modifier_delta = 0.0
    modifiers_applied: List[str] = []

    if first_seen_hours_ago is not None:
        if first_seen_hours_ago <= 48.0:
            modifier_delta += 0.10
            modifiers_applied.append(f"newly_seen_destination ({first_seen_hours_ago:.1f}h ago, +0.10)")
        elif first_seen_hours_ago >= 336.0 and volume_surge_ratio < 5.0:
            modifier_delta -= 0.12
            modifiers_applied.append("established_14d_baseline (-0.12)")

    if host_prevalence >= 4:
        modifier_delta -= 0.15
        modifiers_applied.append(f"high_lan_prevalence ({host_prevalence} hosts, -0.15)")
    elif host_prevalence == 1:
        modifier_delta += 0.05
        modifiers_applied.append("single_host_exclusive (+0.05)")

    potential_exfil = False
    if (exfil_ratio >= 0.70 and total_bytes_out >= 100_000) or volume_surge_ratio >= 5.0:
        potential_exfil = True
        modifier_delta += 0.15
        modifiers_applied.append(
            f"potential_exfiltration (upload_ratio={exfil_ratio:.2f}, surge={volume_surge_ratio:.1f}x, +0.15)"
        )

    if threat_intel_match:
        modifier_delta += 0.25
        modifiers_applied.append("threat_intel_ioc_match (+0.25)")

    proc_lower = (process_name or "").lower()
    exe_lower = (process_executable or "").lower()
    if proc_lower in SUSPICIOUS_PROCESS_NAMES or any(frag in exe_lower for frag in SUSPICIOUS_PATH_FRAGMENTS):
        modifier_delta += 0.15
        modifiers_applied.append(f"suspicious_process_lineage ({process_name or process_executable}, +0.15)")

    if is_off_hours_dominant:
        modifier_delta += 0.05
        modifiers_applied.append("night_window_dominant_activity (+0.05)")

    # Don't inflate pure random noise (base_score < 0.30) into HIGH just from modifiers unless TI matched
    if base_score < 0.30 and not threat_intel_match and not potential_exfil:
        final_score = max(0.0, min(0.45, base_score + max(0.0, modifier_delta * 0.3)))
    else:
        final_score = max(0.0, min(1.0, base_score + modifier_delta))

    if final_score >= 0.85 or threat_intel_match:
        severity = "CRITICAL"
    elif final_score >= 0.72:
        severity = "HIGH"
    elif final_score >= 0.55:
        severity = "MEDIUM"
    elif final_score >= 0.40:
        severity = "LOW"
    else:
        severity = "INFO"

    # Classify beacon pattern
    if fft_stats["cv"] >= 0.08 and final_score >= 0.55:
        pattern = "jittered_beacon"
    elif final_score >= 0.55:
        pattern = "strict_beacon"
    else:
        pattern = "organic_or_low_confidence"

    return {
        "base_score": round(base_score, 4),
        "final_score": round(final_score, 4),
        "severity": severity,
        "pattern": pattern,
        "connection_count": len(ts),
        "has_byte_telemetry": has_bytes,
        "potential_exfiltration": potential_exfil,
        "total_bytes_out": total_bytes_out,
        "total_bytes_in": total_bytes_in,
        "exfil_ratio": round(exfil_ratio, 4),
        "volume_surge_ratio": round(volume_surge_ratio, 2),
        "subscores": {
            "interval_bowley_madm": ts_stats,
            "jitter_fft_cv": fft_stats,
            "data_size_bowley_madm": ds_stats,
            "span_histogram": hist_stats,
        },
        "modifiers_applied": modifiers_applied,
    }


def score_dns_tunneling_group(
    queries: Sequence[Dict[str, Any]],
    has_direct_connection: bool = False,
) -> Dict[str, Any]:
    """Score a (source_ip, registered_domain) DNS query group for covert tunneling / exfil."""
    if not queries:
        return {"score": 0.0, "severity": "INFO", "query_count": 0}

    subdomains: Set[str] = set()
    entropies: List[float] = []
    lengths: List[int] = []
    tunnel_qtype_hits = 0
    tunnel_qtypes = {"TXT", "NULL", "CNAME", "MX", "SRV"}

    for q in queries:
        qname = str(q.get("query_name", "")).strip().lower().rstrip(".")
        sub, _ = extract_registered_domain(qname)
        if sub:
            subdomains.add(sub)
            entropies.append(compute_shannon_entropy(sub.replace(".", "")))
            lengths.append(len(sub))
        qtype = str(q.get("query_type", "A")).upper()
        if qtype in tunnel_qtypes:
            tunnel_qtype_hits += 1

    query_count = len(queries)
    unique_sub_count = len(subdomains)
    avg_entropy = statistics.mean(entropies) if entropies else 0.0
    p95_entropy = percentile_linear(sorted(entropies), 0.95) if entropies else 0.0
    avg_sub_len = statistics.mean(lengths) if lengths else 0.0
    qtype_ratio = tunnel_qtype_hits / max(query_count, 1)

    # Sub-scores in [0, 1]
    cardinality_score = min(1.0, unique_sub_count / 100.0)
    entropy_score = max(0.0, min(1.0, (p95_entropy - 3.0) / 1.4))
    length_score = max(0.0, min(1.0, (avg_sub_len - 14.0) / 36.0))
    qtype_score = min(1.0, qtype_ratio / 0.5)

    base = (
        0.35 * cardinality_score
        + 0.30 * entropy_score
        + 0.25 * length_score
        + 0.10 * qtype_score
    )

    modifiers: List[str] = []
    if not has_direct_connection and unique_sub_count >= 20:
        base = min(1.0, base + 0.15)
        modifiers.append("no_direct_ip_connection_to_domain (+0.15)")
    if unique_sub_count >= 50 and p95_entropy >= 3.6:
        base = min(1.0, base + 0.10)
        modifiers.append("high_entropy_subdomain_stream (+0.10)")

    score = round(max(0.0, min(1.0, base)), 4)
    if score >= 0.85:
        severity = "CRITICAL"
    elif score >= 0.70:
        severity = "HIGH"
    elif score >= 0.50:
        severity = "MEDIUM"
    elif score >= 0.35:
        severity = "LOW"
    else:
        severity = "INFO"

    return {
        "score": score,
        "severity": severity,
        "query_count": query_count,
        "unique_subdomains": unique_sub_count,
        "avg_entropy": round(avg_entropy, 3),
        "p95_entropy": round(p95_entropy, 3),
        "avg_subdomain_len": round(avg_sub_len, 1),
        "tunnel_qtype_ratio": round(qtype_ratio, 3),
        "no_direct_connection": not has_direct_connection,
        "modifiers_applied": modifiers,
    }


# ==============================================================================
# Scoped Allowlist Manager
# ==============================================================================

class BeaconAllowlistManager:
    """Loads, evaluates, and updates scoped (host/process, dest/port) allowlist rules."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path or DEFAULT_ALLOWLIST_PATH
        self._data = self._load()

    def _load(self) -> Dict[str, Any]:
        if self.path.exists():
            try:
                return json.loads(self.path.read_text(encoding="utf-8"))
            except Exception as e:
                logger.warning("Failed to load beacon allowlist %s: %s", self.path, e)
        return {
            "version": 1,
            "ignored_ports": [{"port": 123, "transport": "udp", "reason": "NTP"}],
            "scoped_rules": [],
            "dns_tunnel_allowlist_domains": ["in-addr.arpa", "ip6.arpa", "local", "lan"],
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data, indent=2), encoding="utf-8")

    def get_all(self) -> Dict[str, Any]:
        return self._data

    def add_scoped_rule(
        self,
        destination_patterns: List[str],
        process_patterns: Optional[List[str]] = None,
        host_patterns: Optional[List[str]] = None,
        reason: str = "Analyst approved expected periodic traffic",
        rule_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        rule = {
            "id": rule_id or f"custom-{uuid.uuid4().hex[:8]}",
            "process_patterns": [p.lower() for p in (process_patterns or ["*"])],
            "destination_patterns": [d.lower() for d in destination_patterns],
            "host_patterns": [h.lower() for h in (host_patterns or ["*"])],
            "reason": reason,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._data.setdefault("scoped_rules", []).append(rule)
        self.save()
        return rule

    def remove_scoped_rule(self, rule_id: str) -> bool:
        rules = self._data.get("scoped_rules", [])
        new_rules = [r for r in rules if r.get("id") != rule_id]
        if len(new_rules) == len(rules):
            return False
        self._data["scoped_rules"] = new_rules
        self.save()
        return True

    def is_dns_domain_allowlisted(self, registered_domain: str) -> bool:
        dom = (registered_domain or "").lower().strip(".")
        for allowed in self._data.get("dns_tunnel_allowlist_domains", []):
            a = allowed.lower().strip(".")
            if dom == a or dom.endswith(f".{a}"):
                return True
        return False

    def match(
        self,
        source_ip: str = "",
        host_name: str = "",
        process_name: str = "",
        destination_ip: str = "",
        destination_domain: str = "",
        destination_port: Optional[int] = None,
        transport: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Return matching allowlist rule if the tuple is explicitly suppressed, else None."""
        # 1. Check ignored protocol/ports (e.g. NTP udp/123)
        if destination_port is not None:
            for item in self._data.get("ignored_ports", []):
                p = item.get("port")
                tr = str(item.get("transport", "")).lower()
                if p == int(destination_port) and (not tr or not transport or tr == transport.lower()):
                    return {
                        "id": f"ignored-port-{p}",
                        "reason": item.get("reason", f"Ignored port {p}"),
                    }

        # 2. Check scoped (host + process + destination) rules
        host_candidates = [v.lower() for v in (source_ip, host_name) if v]
        proc_lower = (process_name or "").lower()
        dest_candidates = [v.lower() for v in (destination_ip, destination_domain) if v]

        for rule in self._data.get("scoped_rules", []):
            host_pats = [p.lower() for p in rule.get("host_patterns", ["*"])]
            proc_pats = [p.lower() for p in rule.get("process_patterns", ["*"])]
            dest_pats = [p.lower() for p in rule.get("destination_patterns", [])]

            host_ok = "*" in host_pats or any(
                fnmatch(h, pat) for h in host_candidates for pat in host_pats
            )
            if not host_ok:
                continue

            # Critical security guardrail: if a rule restricts to specific process names
            # (not '*'), it MUST NOT match when process_name is empty or different!
            if "*" in proc_pats:
                proc_ok = True
            else:
                proc_ok = bool(proc_lower) and any(fnmatch(proc_lower, pat) for pat in proc_pats)
            if not proc_ok:
                continue

            dest_ok = any(
                fnmatch(d, pat) for d in dest_candidates for pat in dest_pats
            )
            if dest_ok:
                return rule

        return None


# ==============================================================================
# Main Elastic-Integrated Jarvis Beacon Hunter
# ==============================================================================

class BeaconHunter:
    """Orchestrates multi-source C2 beacon, long-connection, and DNS tunneling hunts on Elastic SIEM."""

    def __init__(
        self,
        es_manager: Optional[ElasticClientManager] = None,
        ai_harness: Optional[Any] = None,
        allowlist_path: Optional[Path] = None,
    ):
        self.es = es_manager or ElasticClientManager()
        self.ai_harness = ai_harness
        self.allowlist = BeaconAllowlistManager(path=allowlist_path)

    @staticmethod
    def _parse_iso_epoch(ts_str: str) -> Optional[float]:
        if not ts_str:
            return None
        try:
            s = ts_str.replace("Z", "+00:00")
            return datetime.fromisoformat(s).timestamp()
        except Exception:
            return None

    async def _fetch_threat_intel_indicators(self) -> Set[str]:
        """Fetch active external IOC IPs and domains from `logs-threat_intel.indicators-*`."""
        client = self.es.get_client()
        iocs: Set[str] = set()
        try:
            res = await client.search(
                index=THREAT_INTEL_INDEX,
                size=500,
                _source=["threat.indicator.ip", "threat.indicator.domain"],
                query={"match_all": {}},
            )
            for hit in res.get("hits", {}).get("hits", []):
                ind = hit.get("_source", {}).get("threat", {}).get("indicator", {})
                if ind.get("ip"):
                    iocs.add(str(ind["ip"]).strip().lower())
                if ind.get("domain"):
                    iocs.add(str(ind["domain"]).strip().lower())
        except Exception:
            pass
        return iocs

    async def _fetch_rolling_baselines(self) -> Dict[str, Dict[str, Any]]:
        """Load 30-day rolling destination baselines from `logs-analytics.beacon_baselines-default`.

        Sorts descending by `@timestamp` so append-only Elasticsearch Data Streams always
        resolve the latest observation per `baseline_key` while preserving the earliest `first_seen`.
        """
        client = self.es.get_client()
        baselines: Dict[str, Dict[str, Any]] = {}
        try:
            res = await client.search(
                index=BEACON_BASELINES_INDEX,
                size=1000,
                sort=[{"@timestamp": {"order": "desc"}}],
                query={"match_all": {}},
            )
            for hit in res.get("hits", {}).get("hits", []):
                src = hit.get("_source", {})
                key = src.get("baseline_key")
                if key and key not in baselines:
                    baselines[key] = src
        except Exception:
            pass
        return baselines

    async def _update_rolling_baseline(
        self,
        baseline_key: str,
        dest: str,
        source_ip: str,
        bytes_out: int,
        existing: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Append a destination's rolling first_seen, host_prevalence, and bytes baseline (Data Stream safe)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        hosts: Set[str] = set(existing.get("observed_hosts", [])) if existing else set()
        if source_ip:
            hosts.add(source_ip)

        first_seen = existing.get("first_seen", now_iso) if existing else now_iso
        prev_bytes = float(existing.get("avg_bytes_out_24h", 0.0)) if existing else 0.0
        obs_count = int(existing.get("observation_count", 0)) if existing else 0
        new_avg_bytes = (
            ((prev_bytes * obs_count) + bytes_out) / (obs_count + 1)
            if bytes_out > 0
            else prev_bytes
        )

        doc = {
            "@timestamp": now_iso,
            "baseline_key": baseline_key,
            "destination": dest,
            "first_seen": first_seen,
            "last_seen": now_iso,
            "observed_hosts": sorted(hosts),
            "host_prevalence": len(hosts),
            "avg_bytes_out_24h": round(new_avg_bytes, 2),
            "observation_count": obs_count + 1,
        }
        try:
            client = self.es.get_client()
            await client.index(index=BEACON_BASELINES_INDEX, op_type="create", document=doc)
        except Exception as e:
            logger.warning("Failed to persist rolling beacon baseline %s: %s", baseline_key, e)
        return doc

    async def _collect_flow_and_endpoint_events(
        self,
        hours_back: int = 24,
        include_internal: bool = False,
        max_events_per_source: int = 5000,
    ) -> Tuple[Dict[Tuple[str, str, int], Dict[str, Any]], Dict[str, int]]:
        """Collect outbound connection time-series from NetFlow, Sysmon EID 3, and Auditbeat."""
        client = self.es.get_client()
        since = f"now-{hours_back}h"
        groups: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
        source_counts = {"netflow": 0, "sysmon_eid3": 0, "auditbeat_socket": 0}

        def _ensure_group(src_ip: str, dst_ip: str, dst_port: int) -> Dict[str, Any]:
            key = (src_ip, dst_ip, dst_port)
            if key not in groups:
                groups[key] = {
                    "source_ip": src_ip,
                    "source_mac": "",
                    "destination_ip": dst_ip,
                    "destination_port": dst_port,
                    "host_name": KNOWN_INTERNAL_ASSETS.get(src_ip, ""),
                    "transport": "",
                    "timestamps": [],
                    "bytes_out": [],
                    "bytes_in": [],
                    "durations_sec": [],
                    "processes": defaultdict(int),
                    "executables": defaultdict(int),
                    "parents": defaultdict(int),
                    "users": set(),
                    "sources": set(),
                    "destination_geo": {},
                    "destination_as": {},
                }
            return groups[key]

        # 1. UniFi UDR NetFlow / IPFIX (All LAN & IoT devices)
        try:
            nf_res = await client.search(
                index="logs-network.netflow-*",
                size=max_events_per_source,
                sort=[{"@timestamp": "asc"}],
                _source=[
                    "@timestamp", "source.ip", "source.mac", "destination.ip", "destination.port",
                    "network.transport", "source.bytes", "destination.bytes",
                    "event.duration", "destination.geo", "destination.as",
                ],
                query={"range": {"@timestamp": {"gte": since}}},
            )
            for hit in nf_res.get("hits", {}).get("hits", []):
                doc = hit.get("_source", {})
                src_ip = str(doc.get("source", {}).get("ip", "")).strip()
                dst_ip = str(doc.get("destination", {}).get("ip", "")).strip()
                dst_port = int(doc.get("destination", {}).get("port", 0) or 0)
                if not src_ip or not dst_ip:
                    continue
                if not include_internal and is_private_or_special_ip(dst_ip):
                    continue
                ts = self._parse_iso_epoch(doc.get("@timestamp", ""))
                if ts is None:
                    continue

                g = _ensure_group(src_ip, dst_ip, dst_port)
                g["timestamps"].append(ts)
                g["sources"].add("netflow")
                if doc.get("source", {}).get("mac") and not g["source_mac"]:
                    g["source_mac"] = str(doc["source"]["mac"]).lower()
                if doc.get("network", {}).get("transport"):
                    g["transport"] = str(doc["network"]["transport"]).lower()
                if doc.get("source", {}).get("bytes") is not None:
                    g["bytes_out"].append(float(doc["source"]["bytes"]))
                if doc.get("destination", {}).get("bytes") is not None:
                    g["bytes_in"].append(float(doc["destination"]["bytes"]))
                if doc.get("event", {}).get("duration") is not None:
                    g["durations_sec"].append(float(doc["event"]["duration"]) / 1e9)
                if doc.get("destination", {}).get("geo") and not g["destination_geo"]:
                    g["destination_geo"] = doc["destination"]["geo"]
                if doc.get("destination", {}).get("as") and not g["destination_as"]:
                    g["destination_as"] = doc["destination"]["as"]
                source_counts["netflow"] += 1
        except Exception as e:
            logger.debug("NetFlow query skipped/unavailable: %s", e)

        # 2. Windows Sysmon Event ID 3 (NetworkConnect) — adds process attribution
        try:
            sys_res = await client.search(
                index="winlogbeat-*",
                size=max_events_per_source,
                sort=[{"@timestamp": "asc"}],
                _source=[
                    "@timestamp", "host.name", "source.ip", "destination.ip", "destination.port",
                    "network.transport", "process.name", "process.executable",
                    "process.parent.name", "user.name",
                ],
                query={
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": since}}},
                            {"term": {"event.code": "3"}},
                        ]
                    }
                },
            )
            for hit in sys_res.get("hits", {}).get("hits", []):
                doc = hit.get("_source", {})
                src_ip = str(doc.get("source", {}).get("ip", "")).strip()
                dst_ip = str(doc.get("destination", {}).get("ip", "")).strip()
                dst_port = int(doc.get("destination", {}).get("port", 0) or 0)
                if not src_ip or not dst_ip:
                    continue
                if not include_internal and is_private_or_special_ip(dst_ip):
                    continue
                ts = self._parse_iso_epoch(doc.get("@timestamp", ""))
                if ts is None:
                    continue

                g = _ensure_group(src_ip, dst_ip, dst_port)
                # Avoid double-counting timestamps if NetFlow already captured this flow,
                # while still enriching process attribution!
                if "netflow" not in g["sources"]:
                    g["timestamps"].append(ts)
                g["sources"].add("sysmon_eid3")
                if doc.get("host", {}).get("name"):
                    g["host_name"] = str(doc["host"]["name"])
                if doc.get("network", {}).get("transport") and not g["transport"]:
                    g["transport"] = str(doc["network"]["transport"]).lower()
                proc = doc.get("process", {})
                if proc.get("name"):
                    g["processes"][str(proc["name"])] += 1
                if proc.get("executable"):
                    g["executables"][str(proc["executable"])] += 1
                if proc.get("parent", {}).get("name"):
                    g["parents"][str(proc["parent"]["name"])] += 1
                if doc.get("user", {}).get("name"):
                    g["users"].add(str(doc["user"]["name"]))
                source_counts["sysmon_eid3"] += 1
        except Exception as e:
            logger.debug("Sysmon EID 3 query skipped/unavailable: %s", e)

        # 3. Linux/Proxmox Auditbeat system.socket
        try:
            ab_res = await client.search(
                index="auditbeat-*",
                size=max_events_per_source,
                sort=[{"@timestamp": "asc"}],
                _source=[
                    "@timestamp", "host.name", "source.ip", "destination.ip", "destination.port",
                    "network.transport", "network.direction", "event.duration",
                    "process.name", "process.executable", "user.name",
                ],
                query={
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": since}}},
                            {"term": {"event.dataset": "socket"}},
                        ]
                    }
                },
            )
            for hit in ab_res.get("hits", {}).get("hits", []):
                doc = hit.get("_source", {})
                src_ip = str(doc.get("source", {}).get("ip", "")).strip()
                dst_ip = str(doc.get("destination", {}).get("ip", "")).strip()
                dst_port = int(doc.get("destination", {}).get("port", 0) or 0)
                if not src_ip or not dst_ip:
                    continue
                if not include_internal and is_private_or_special_ip(dst_ip):
                    continue
                ts = self._parse_iso_epoch(doc.get("@timestamp", ""))
                if ts is None:
                    continue

                g = _ensure_group(src_ip, dst_ip, dst_port)
                if "netflow" not in g["sources"]:
                    g["timestamps"].append(ts)
                g["sources"].add("auditbeat_socket")
                if doc.get("host", {}).get("name"):
                    g["host_name"] = str(doc["host"]["name"])
                if doc.get("network", {}).get("transport") and not g["transport"]:
                    g["transport"] = str(doc["network"]["transport"]).lower()
                if doc.get("event", {}).get("duration") is not None:
                    g["durations_sec"].append(float(doc["event"]["duration"]) / 1e9)
                proc = doc.get("process", {})
                if proc.get("name"):
                    g["processes"][str(proc["name"])] += 1
                if proc.get("executable"):
                    g["executables"][str(proc["executable"])] += 1
                if doc.get("user", {}).get("name"):
                    g["users"].add(str(doc["user"]["name"]))
                source_counts["auditbeat_socket"] += 1
        except Exception as e:
            logger.debug("Auditbeat socket query skipped/unavailable: %s", e)

        return groups, source_counts

    async def hunt_beacons(
        self,
        hours_back: int = 24,
        min_connections: int = 10,
        min_span_minutes: float = 30.0,
        include_internal: bool = False,
        include_suppressed: bool = False,
        top_n: int = 15,
        generate_ai_triage: bool = False,
        persist_results: bool = True,
    ) -> Dict[str, Any]:
        """Run full RITA + FFT beacon & strobe analysis across NetFlow, Sysmon, and Auditbeat."""
        now_utc = datetime.now(timezone.utc)
        groups, source_counts = await self._collect_flow_and_endpoint_events(
            hours_back=hours_back,
            include_internal=include_internal,
        )
        threat_iocs = await self._fetch_threat_intel_indicators()
        baselines = await self._fetch_rolling_baselines()

        # Compute live LAN prevalence per destination IP in this window
        dest_hosts: Dict[str, Set[str]] = defaultdict(set)
        for src_ip, dst_ip, _ in groups.keys():
            dest_hosts[dst_ip].add(src_ip)

        findings: List[Dict[str, Any]] = []
        strobes: List[Dict[str, Any]] = []
        suppressed_count = 0

        for (src_ip, dst_ip, dst_port), g in groups.items():
            ts = sorted(g["timestamps"])
            if len(ts) < min_connections:
                continue

            span_min = (ts[-1] - ts[0]) / 60.0 if len(ts) >= 2 else 0.0

            top_proc = max(g["processes"].items(), key=lambda x: x[1])[0] if g["processes"] else ""
            top_exe = max(g["executables"].items(), key=lambda x: x[1])[0] if g["executables"] else ""
            top_parent = max(g["parents"].items(), key=lambda x: x[1])[0] if g["parents"] else ""

            # Check strobes (rapid-fire >= 1000 connections/hour)
            conn_per_hour = len(ts) / max(span_min / 60.0, 1.0 / 60.0)
            if len(ts) >= 100 and conn_per_hour >= 1000.0:
                strobes.append({
                    "source_ip": src_ip,
                    "host_name": g["host_name"],
                    "destination_ip": dst_ip,
                    "destination_port": dst_port,
                    "connection_count": len(ts),
                    "rate_per_hour": round(conn_per_hour, 1),
                    "process_name": top_proc,
                    "sources": sorted(g["sources"]),
                })

            if span_min < min_span_minutes:
                continue

            baseline_key = f"dest:{dst_ip}"
            existing_bl = baselines.get(baseline_key)
            first_seen_hours_ago: Optional[float] = None
            if existing_bl and existing_bl.get("first_seen"):
                fs_ep = self._parse_iso_epoch(existing_bl["first_seen"])
                if fs_ep is not None:
                    first_seen_hours_ago = max(0.0, (now_utc.timestamp() - fs_ep) / 3600.0)
            else:
                # Never seen in rolling baseline -> treat as newly observed
                first_seen_hours_ago = 0.0

            combined_hosts = set(dest_hosts[dst_ip])
            if existing_bl:
                combined_hosts.update(existing_bl.get("observed_hosts", []))
            prevalence = max(1, len(combined_hosts))

            baseline_bytes = float(existing_bl.get("avg_bytes_out_24h", 0.0)) if existing_bl else None

            # Check off-hours dominance (22:00 - 07:00 local time)
            night_hits = sum(
                1 for t in ts
                if datetime.fromtimestamp(t).astimezone().hour >= 22
                or datetime.fromtimestamp(t).astimezone().hour < 7
            )
            is_off_hours = (night_hits / len(ts)) >= 0.65

            scored = score_beacon_series(
                timestamps_sec=ts,
                bytes_out=g["bytes_out"],
                bytes_in=g["bytes_in"],
                window_hours=float(hours_back),
                baseline_bytes_out=baseline_bytes,
                first_seen_hours_ago=first_seen_hours_ago,
                host_prevalence=prevalence,
                threat_intel_match=(dst_ip.lower() in threat_iocs),
                process_name=top_proc,
                process_executable=top_exe,
                is_off_hours_dominant=is_off_hours,
            )

            # Evaluate scoped allowlist
            allow_rule = self.allowlist.match(
                source_ip=src_ip,
                host_name=g["host_name"],
                process_name=top_proc,
                destination_ip=dst_ip,
                destination_port=dst_port,
                transport=g["transport"],
            )
            # Even if allowlisted, override suppression if an exfiltration surge >= 10x occurs!
            is_suppressed = bool(allow_rule) and scored["volume_surge_ratio"] < 10.0

            if persist_results:
                await self._update_rolling_baseline(
                    baseline_key=baseline_key,
                    dest=dst_ip,
                    source_ip=src_ip,
                    bytes_out=scored["total_bytes_out"],
                    existing=existing_bl,
                )

            if is_suppressed:
                suppressed_count += 1
                if not include_suppressed:
                    continue

            finding = {
                "@timestamp": now_utc.isoformat(),
                "finding_id": f"bcn-{uuid.uuid4().hex[:10]}",
                "finding_type": "c2_beacon",
                "source_ip": src_ip,
                "source_mac": g["source_mac"],
                "host_name": g["host_name"] or src_ip,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "transport": g["transport"] or "tcp",
                "process_name": top_proc,
                "process_executable": top_exe,
                "process_parent": top_parent,
                "users": sorted(g["users"]),
                "telemetry_sources": sorted(g["sources"]),
                "destination_geo": g["destination_geo"],
                "destination_as": g["destination_as"],
                "host_prevalence": prevalence,
                "first_seen_hours_ago": round(first_seen_hours_ago, 1) if first_seen_hours_ago is not None else 0.0,
                "allowlisted": is_suppressed,
                "allowlist_rule": allow_rule.get("id") if allow_rule else None,
                **scored,
            }
            if is_suppressed:
                finding["severity"] = "SUPPRESSED"
            findings.append(finding)

        findings.sort(key=lambda f: f["final_score"], reverse=True)
        top_findings = findings[:top_n]

        # Persist findings and emit HIGH/CRITICAL detections (alerting only; zero auto-block)
        if persist_results and top_findings:
            client = self.es.get_client()
            for f in top_findings:
                if f.get("allowlisted"):
                    continue
                try:
                    await client.index(index=BEACON_FINDINGS_INDEX, id=f["finding_id"], op_type="create", document=f)
                except Exception as e:
                    logger.warning("Failed to index beacon finding %s: %s", f["finding_id"], e)
                if f["severity"] in {"HIGH", "CRITICAL"}:
                    det_doc = {
                        "@timestamp": now_utc.isoformat(),
                        "event": {
                            "kind": "signal",
                            "category": ["intrusion_detection", "network"],
                            "dataset": "jarvis.beacon_hunter",
                            "severity_label": f["severity"],
                        },
                        "rule": {
                            "name": f"[Jarvis Beacon Hunter] {f['pattern'].replace('_', ' ').title()} ({f['source_ip']} -> {f['destination_ip']}:{f['destination_port']})",
                            "severity": f["severity"],
                            "threat_tactic": "Command and Control (T1071)",
                        },
                        "host": {"name": f["host_name"], "ip": f["source_ip"]},
                        "source": {"ip": f["source_ip"]},
                        "destination": {"ip": f["destination_ip"], "port": f["destination_port"]},
                        "process": {"name": f["process_name"], "executable": f["process_executable"]},
                        "beacon": {
                            "score": f["final_score"],
                            "pattern": f["pattern"],
                            "connection_count": f["connection_count"],
                            "median_interval_sec": f["subscores"]["interval_bowley_madm"]["median"],
                            "fft_snr": f["subscores"]["jitter_fft_cv"]["fft_snr"],
                            "potential_exfiltration": f["potential_exfiltration"],
                        },
                        "message": (
                            f"Beacon score {f['final_score']:.2f} ({f['severity']}) from {f['host_name']} "
                            f"to {f['destination_ip']}:{f['destination_port']} ({f['connection_count']} conns, "
                            f"median interval {f['subscores']['interval_bowley_madm']['median']:.1f}s)"
                        ),
                    }
                    try:
                        await client.index(index=DETECTIONS_INDEX, id=f"det-{f['finding_id']}", op_type="create", document=det_doc)
                    except Exception as e:
                        logger.warning("Failed to emit beacon detection %s: %s", f["finding_id"], e)

        # Optional Local Ollama AI Triage on Top Un-Suppressed High/Medium Anomalies
        ai_summary: Optional[str] = None
        actionable = [f for f in top_findings if not f.get("allowlisted") and f["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}]
        if generate_ai_triage and self.ai_harness and actionable:
            prompt_lines = [
                "You are Jarvis SecOps AI. Triage these top statistical C2 beaconing anomalies from our Elastic SIEM.",
                "For each lead, state whether it looks like benign automation (explain why) or suspicious C2/exfiltration, and recommend next action (investigate, add scoped allowlist, or isolate).",
                "",
            ]
            for f in actionable[:5]:
                prompt_lines.append(
                    f"- {f['severity']} (score={f['final_score']:.2f}, pattern={f['pattern']}): "
                    f"{f['host_name']} ({f['source_ip']}) -> {f['destination_ip']}:{f['destination_port']} "
                    f"| proc={f['process_name'] or 'unknown(unmanaged/NetFlow)'} | conns={f['connection_count']} "
                    f"| median_dt={f['subscores']['interval_bowley_madm']['median']}s "
                    f"| cv={f['subscores']['jitter_fft_cv']['cv']} | fft_snr={f['subscores']['jitter_fft_cv']['fft_snr']} "
                    f"| bytes_out={f['total_bytes_out']} | exfil={f['potential_exfiltration']} "
                    f"| modifiers={f['modifiers_applied']}"
                )
            try:
                ai_res = await self.ai_harness.execute_and_audit(
                    prompt="\n".join(prompt_lines),
                    task_type="beacon-triage",
                    model="llama3.2:3b",
                    agent_id="jarvis-beacon-hunter",
                    temperature=0.2,
                    max_tokens=512,
                )
                ai_summary = ai_res.get("completion")
            except Exception as e:
                logger.warning("Beacon AI triage skipped: %s", e)

        high_crit = [f for f in findings if not f.get("allowlisted") and f["severity"] in {"CRITICAL", "HIGH"}]
        return {
            "status": "completed",
            "timestamp": now_utc.isoformat(),
            "window_hours": hours_back,
            "telemetry_events_scanned": source_counts,
            "unique_pairs_evaluated": len(groups),
            "suppressed_by_allowlist": suppressed_count,
            "high_or_critical_count": len(high_crit),
            "strobe_count": len(strobes),
            "findings": top_findings,
            "strobes": strobes[:10],
            "ai_triage_summary": ai_summary,
        }

    async def hunt_long_connections(
        self,
        hours_back: int = 24,
        single_session_min_sec: float = 3600.0,
        cumulative_min_sec: float = 14400.0,
        include_internal: bool = False,
        top_n: int = 15,
    ) -> Dict[str, Any]:
        """Identify persistent long-lived external connections (reverse shells, SSH/HTTPS tunnels)."""
        groups, source_counts = await self._collect_flow_and_endpoint_events(
            hours_back=hours_back,
            include_internal=include_internal,
        )
        leads: List[Dict[str, Any]] = []
        for (src_ip, dst_ip, dst_port), g in groups.items():
            durs = [d for d in g["durations_sec"] if d > 0]
            if not durs:
                continue
            max_dur = max(durs)
            total_dur = sum(durs)
            if max_dur < single_session_min_sec and total_dur < cumulative_min_sec:
                continue

            top_proc = max(g["processes"].items(), key=lambda x: x[1])[0] if g["processes"] else ""
            allow_rule = self.allowlist.match(
                source_ip=src_ip,
                host_name=g["host_name"],
                process_name=top_proc,
                destination_ip=dst_ip,
                destination_port=dst_port,
                transport=g["transport"],
            )
            if allow_rule:
                continue

            severity = "CRITICAL" if max_dur >= single_session_min_sec * 4 else "HIGH" if max_dur >= single_session_min_sec * 2 else "MEDIUM"
            leads.append({
                "source_ip": src_ip,
                "source_mac": g["source_mac"],
                "host_name": g["host_name"] or src_ip,
                "destination_ip": dst_ip,
                "destination_port": dst_port,
                "transport": g["transport"] or "tcp",
                "process_name": top_proc,
                "max_single_duration_sec": round(max_dur, 1),
                "cumulative_duration_sec": round(total_dur, 1),
                "session_count": len(durs),
                "total_bytes_out": int(sum(g["bytes_out"])),
                "total_bytes_in": int(sum(g["bytes_in"])),
                "severity": severity,
                "telemetry_sources": sorted(g["sources"]),
            })

        leads.sort(key=lambda x: (x["max_single_duration_sec"], x["cumulative_duration_sec"]), reverse=True)
        return {
            "status": "completed",
            "window_hours": hours_back,
            "telemetry_events_scanned": source_counts,
            "long_connections_count": len(leads),
            "long_connections": leads[:top_n],
        }

    async def hunt_dns_tunneling(
        self,
        hours_back: int = 24,
        min_queries: int = 15,
        top_n: int = 15,
    ) -> Dict[str, Any]:
        """Detect DNS tunneling, covert exfiltration, and DNS beaconing across Sysmon EID 22 & logs-network.dns-*."""
        client = self.es.get_client()
        since = f"now-{hours_back}h"

        # Group queries by (source_host_or_ip, registered_domain)
        dns_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        resolved_ips_by_group: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        source_counts = {"sysmon_eid22": 0, "central_dns": 0}

        # 1. Windows Sysmon Event ID 22 (DNSEvent)
        try:
            res = await client.search(
                index="winlogbeat-*",
                size=5000,
                _source=[
                    "@timestamp", "host.name", "host.ip", "dns.question.name",
                    "dns.question.type", "dns.resolved_ip", "process.name",
                    "winlog.event_data.QueryName", "winlog.event_data.QueryResults",
                ],
                query={
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": since}}},
                            {"term": {"event.code": "22"}},
                        ]
                    }
                },
            )
            for hit in res.get("hits", {}).get("hits", []):
                doc = hit.get("_source", {})
                qname = (
                    doc.get("dns", {}).get("question", {}).get("name")
                    or doc.get("winlog", {}).get("event_data", {}).get("QueryName")
                    or ""
                )
                if not qname:
                    continue
                _, reg_dom = extract_registered_domain(qname)
                if not reg_dom or self.allowlist.is_dns_domain_allowlisted(reg_dom):
                    continue
                host_id = str(doc.get("host", {}).get("name") or "unknown-windows")
                ts = self._parse_iso_epoch(doc.get("@timestamp", ""))
                key = (host_id, reg_dom)
                dns_groups[key].append({
                    "query_name": qname,
                    "query_type": doc.get("dns", {}).get("question", {}).get("type", "A"),
                    "process_name": doc.get("process", {}).get("name", ""),
                    "timestamp": ts,
                })
                for rip in (doc.get("dns", {}).get("resolved_ip") or []):
                    resolved_ips_by_group[key].add(str(rip))
                source_counts["sysmon_eid22"] += 1
        except Exception as e:
            logger.debug("Sysmon EID 22 DNS query skipped: %s", e)

        # 2. Phase 2 Plug-and-Play Central DNS LXC (`logs-network.dns-*`)
        try:
            dns_res = await client.search(
                index="logs-network.dns-*",
                size=5000,
                _source=["@timestamp", "source.ip", "dns.question.name", "dns.question.type", "dns.resolved_ip"],
                query={"range": {"@timestamp": {"gte": since}}},
            )
            for hit in dns_res.get("hits", {}).get("hits", []):
                doc = hit.get("_source", {})
                qname = str(doc.get("dns", {}).get("question", {}).get("name") or "")
                if not qname:
                    continue
                _, reg_dom = extract_registered_domain(qname)
                if not reg_dom or self.allowlist.is_dns_domain_allowlisted(reg_dom):
                    continue
                src_ip = str(doc.get("source", {}).get("ip") or "unknown-client")
                ts = self._parse_iso_epoch(doc.get("@timestamp", ""))
                key = (src_ip, reg_dom)
                dns_groups[key].append({
                    "query_name": qname,
                    "query_type": doc.get("dns", {}).get("question", {}).get("type", "A"),
                    "process_name": "",
                    "timestamp": ts,
                })
                for rip in (doc.get("dns", {}).get("resolved_ip") or []):
                    resolved_ips_by_group[key].add(str(rip))
                source_counts["central_dns"] += 1
        except Exception as e:
            logger.debug("Central DNS index not yet active: %s", e)

        # Cross-check direct connections (RITA v5 "No Direct Connection" modifier)
        connected_dst_ips: Set[str] = set()
        if dns_groups:
            flow_groups, _ = await self._collect_flow_and_endpoint_events(hours_back=hours_back)
            connected_dst_ips = {dst_ip for _, dst_ip, _ in flow_groups.keys()}

        findings: List[Dict[str, Any]] = []
        for (source_entity, reg_dom), queries in dns_groups.items():
            if len(queries) < min_queries:
                continue

            resolved_set = resolved_ips_by_group.get((source_entity, reg_dom), set())
            has_direct = bool(resolved_set and (resolved_set & connected_dst_ips))

            scored = score_dns_tunneling_group(queries, has_direct_connection=has_direct)

            # Also compute DNS query cadence beaconing (catches rotating-CDN C2 beacons!)
            q_ts = [q["timestamp"] for q in queries if q.get("timestamp") is not None]
            dns_beacon = (
                score_beacon_series(q_ts, window_hours=float(hours_back))
                if len(q_ts) >= min_queries
                else None
            )

            procs = defaultdict(int)
            for q in queries:
                if q.get("process_name"):
                    procs[q["process_name"]] += 1
            top_proc = max(procs.items(), key=lambda x: x[1])[0] if procs else ""

            # Check scoped allowlist by domain + process
            allow_rule = self.allowlist.match(
                source_ip=source_entity,
                host_name=source_entity,
                process_name=top_proc,
                destination_domain=reg_dom,
            )
            if allow_rule:
                continue

            findings.append({
                "source_entity": source_entity,
                "registered_domain": reg_dom,
                "process_name": top_proc,
                "tunneling": scored,
                "dns_beacon_score": dns_beacon["final_score"] if dns_beacon else 0.0,
                "dns_beacon_pattern": dns_beacon["pattern"] if dns_beacon else "insufficient_data",
                "combined_risk_score": round(
                    max(scored["score"], (dns_beacon["final_score"] if dns_beacon else 0.0)), 4
                ),
                "severity": scored["severity"],
            })

        findings.sort(key=lambda x: x["combined_risk_score"], reverse=True)
        return {
            "status": "completed",
            "window_hours": hours_back,
            "telemetry_events_scanned": source_counts,
            "domains_evaluated": len(dns_groups),
            "findings": findings[:top_n],
        }
