"""Forensic Peak-Hour Telemetry Analyzer & Offline Interactive HTML Timeline Generator.

Reads noon-to-noon evening sessions (12:00 Day D -> 12:00 Day D+1 in fixed Algeria
Standard Time UTC+01:00 derived from epoch_ms) from daily CSV and JSONL logs, applies
piecewise Cloudflare ts= clock-offset correction at read time without modifying raw
files, separates remote router ICMP errors from local OS errors, segments timelines at
gaps/restarts/TTL shifts, flags left-censored degradation, estimates autocorrelation-safe
Descriptive Transition Windows (1-minute medians + Newey-West/overdispersion null test +
5-minute block bootstrap + empirical 10-90% ramp spans), generates an XSS-safe two-layer
Arabic/RTL offline HTML report, and exports a strict allowlist-sanitized, session-sliced
non-HTML Telegram share bundle.
"""

from __future__ import annotations

import argparse
import bisect
import csv
import ctypes
import html as html_lib
import io
import json
import math
import os
import random
import re
import statistics
import subprocess
import sys
import zipfile
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

_APP_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _APP_DIR.parent if _APP_DIR.name.lower() == "app" else _APP_DIR
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

from icmp_win32 import REMOTE_ICMP_STATUSES, is_public_ipv4, mask_ipv4  # noqa: E402
from wan_events import (  # noqa: E402
    detect_dead_target_intervals,
    detect_host_stalls,
    detect_wan_blackouts,
    get_corridor_map,
)

# Map legacy v1.0-alpha target IDs to neutral geographic IDs for backward compatibility
LEGACY_TARGET_MAP = {
    "eu_mad_spain": "eu_madrid",
    "eu_fra_decix": "eu_frankfurt",
    "eu_ams_cogent": "eu_amsterdam",
}

ALGERIA_TZ = timezone(timedelta(hours=1))  # Fixed UTC+01:00 (Algeria has no DST)
NOON_SEC = 12 * 3600  # 43200s
RTT_TIMEOUT = -1
RTT_LOCAL_ERR = -2
RTT_NET_ERR = -3

# Session seconds are relative to 12:00:00 of session start date D (0 = 12:00 D, 43200 = 00:00 D+1)
PEAK_START_S = 7 * 3600       # 19:00:00
PEAK_END_S = 11 * 3600        # 23:00:00
EVENING_COV_START_S = 6 * 3600 + 30 * 60   # 18:30:00
EVENING_COV_END_S = 11 * 3600 + 30 * 60    # 23:30:00
WORST_HOUR_START_S = 6 * 3600              # 18:00:00 Day D
WORST_HOUR_END_S = 14 * 3600               # 02:00:00 Day D+1 (midnight-safe for Ramadan/summer)
WORST_HOUR_LEN_S = 3600
WORST_HOUR_STRIDE_S = 300                  # 5-minute sliding stride
WORST_HOUR_MIN_VALID_MINS = 45             # >= 45 valid minutes required per 60-min window


def _normalize_carrier(name: str) -> str:
    s = (name or "").strip()
    if s in ("AT-Cloudflare Algiers (ALG)", "AT-Cloudflare Oran (ORN)"):
        return "Cloudflare"
    return s


def _ipv4_prefix16(ip_val: Any) -> Optional[str]:
    """Return 'A.B.' for a public IPv4 (or masked 'A.B.x.x'), else None."""
    s = str(ip_val or "").strip()
    if not s or s == "*":
        return None
    parts = s.split(".")
    if len(parts) != 4 or not (parts[0].isdigit() and parts[1].isdigit()):
        return None
    a, b = int(parts[0]), int(parts[1])
    if not (0 <= a <= 255 and 0 <= b <= 255):
        return None
    if (
        a in (0, 10, 127)
        or (a == 100 and 64 <= b <= 127)
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
    ):
        return None
    return f"{a}.{b}."


def _in_prefixes16(ip_val: str, prefixes16: Optional[Set[str]]) -> bool:
    if not ip_val or not prefixes16 or not is_public_ipv4(ip_val):
        return False
    p16 = _ipv4_prefix16(ip_val)
    return p16 is not None and p16 in prefixes16


def _mask_html_hop_ip(
    hop_num: int,
    ip_val: str,
    participant_prefixes16: Optional[Set[str]] = None,
    is_final_ok: bool = False,
) -> Tuple[str, bool]:
    """Mask hops 1-3 and any intermediate hop in the participant's /16 in rendered HTML tables."""
    if not ip_val or ip_val == "*":
        return ip_val, False
    if hop_num <= 3 or (not is_final_ok and _in_prefixes16(ip_val, participant_prefixes16)):
        return mask_ipv4(ip_val, keep_octets=2), True
    return ip_val, False


def _safe_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        return float(val)
    if isinstance(val, str):
        try:
            v = float(val.strip())
            return v if math.isfinite(v) else default
        except ValueError:
            return default
    return default


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, float) and math.isfinite(val):
        return int(round(val))
    if isinstance(val, str):
        try:
            return int(float(val.strip()))
        except ValueError:
            return default
    return default


def _json_for_script(obj: Any) -> str:
    """Serialize JSON safely for inline <script> blocks (blocks </script> and <!--<script> breakouts)."""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def session_sec_to_hms(session_sec: int) -> str:
    """Convert session offset (0 = 12:00:00 Day D) to wall-clock HH:MM:SS (UTC+01:00)."""
    wall_sec = (int(session_sec) + NOON_SEC) % 86400
    h, rem = divmod(wall_sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def load_config(config_path: Path) -> Dict[str, Any]:
    if config_path.exists():
        with open(config_path, "r", encoding="utf-8-sig") as f:
            return json.load(f)
    return {"targets": []}


def _parse_date(day_str: str) -> Optional[date]:
    try:
        return datetime.strptime(day_str, "%Y-%m-%d").date()
    except ValueError:
        return None


def _parse_ts_to_day_and_sec(ts: str) -> Optional[Tuple[str, int]]:
    if len(ts) < 19:
        return None
    try:
        day_str = ts[:10]
        hh = int(ts[11:13])
        mm = int(ts[14:16])
        ss = int(ts[17:19])
        if not (0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59):
            return None
        return day_str, hh * 3600 + mm * 60 + ss
    except ValueError:
        return None


def _epoch_ms_to_dz_day_and_sec(epoch_ms: int, clock_offset_s: float = 0.0) -> Optional[Tuple[str, int]]:
    """Convert UTC epoch_ms (minus clock_offset_s) to fixed Algeria Time (UTC+01:00, no DST)."""
    try:
        ts_s = (epoch_ms / 1000.0) - clock_offset_s
        dt = datetime.fromtimestamp(ts_s, tz=ALGERIA_TZ)
        return dt.strftime("%Y-%m-%d"), dt.hour * 3600 + dt.minute * 60 + dt.second
    except (OSError, OverflowError, ValueError):
        return None


def _row_to_dz_day_and_sec(
    epoch_ms_raw: Any,
    ts_local_raw: str,
    clock_offset_s: float = 0.0,
) -> Optional[Tuple[str, int]]:
    """Prefer epoch_ms -> fixed UTC+01:00; fall back to timestamp_local only if epoch_ms is absent."""
    if epoch_ms_raw not in (None, ""):
        try:
            ep = int(float(str(epoch_ms_raw).strip()))
            if ep > 1_000_000_000_000:  # valid ms epoch
                res = _epoch_ms_to_dz_day_and_sec(ep, clock_offset_s=clock_offset_s)
                if res is not None:
                    return res
        except ValueError:
            pass
    parsed = _parse_ts_to_day_and_sec(ts_local_raw)
    if parsed is not None and abs(clock_offset_s) >= 1.0:
        d_obj = _parse_date(parsed[0])
        if d_obj is not None:
            dt = datetime(d_obj.year, d_obj.month, d_obj.day, tzinfo=ALGERIA_TZ) + timedelta(
                seconds=parsed[1] - clock_offset_s
            )
            return dt.strftime("%Y-%m-%d"), dt.hour * 3600 + dt.minute * 60 + dt.second
    return parsed


def _map_day_sec_to_session(
    row_day: str,
    wall_sec: int,
    d_str: str,
    nd_str: str,
    single_file_mode: bool,
) -> Optional[int]:
    if single_file_mode:
        return (wall_sec - NOON_SEC) if wall_sec >= NOON_SEC else (wall_sec + NOON_SEC)
    if row_day == d_str and wall_sec >= NOON_SEC:
        return wall_sec - NOON_SEC
    if row_day == nd_str and wall_sec < NOON_SEC:
        return wall_sec + NOON_SEC
    return None


class _ClockOffsetModel:
    """Piecewise-constant clock-offset lookup derived from cf_trace ts= events (never mutates raw logs)."""

    def __init__(self, raw_meta_events: List[Dict[str, Any]]) -> None:
        self.by_session: Dict[str, List[Tuple[int, float]]] = defaultdict(list)
        self.global_pts: List[Tuple[int, float]] = []
        self.max_abs_offset_s: float = 0.0
        self.applied: bool = False

        for ev in raw_meta_events:
            if ev.get("event_type") != "cf_trace":
                continue
            off = ev.get("clock_offset_s")
            if not isinstance(off, (int, float)) or isinstance(off, bool) or not math.isfinite(off):
                continue
            off_f = float(off)
            if abs(off_f) > self.max_abs_offset_s:
                self.max_abs_offset_s = abs(off_f)
            ep = _safe_int(ev.get("epoch_ms"), 0)
            if ep <= 1_000_000_000_000:
                continue
            sid = str(ev.get("session_id") or "").strip()
            if sid:
                self.by_session[sid].append((ep, off_f))
            self.global_pts.append((ep, off_f))

        for sid in self.by_session:
            self.by_session[sid].sort(key=lambda x: x[0])
        self.global_pts.sort(key=lambda x: x[0])

    def offset_for(self, epoch_ms: int, session_id: str = "") -> float:
        """Return piecewise clock offset (wall - cf_ts) if |offset| > 15s, else 0.0."""
        pts = self.by_session.get(session_id) if session_id else None
        if not pts:
            pts = self.global_pts
        if not pts or epoch_ms <= 0:
            return 0.0
        eps = [p[0] for p in pts]
        idx = bisect.bisect_left(eps, epoch_ms)
        if idx == 0:
            cand = pts[0]
        elif idx >= len(pts):
            cand = pts[-1]
        else:
            cand = pts[idx - 1] if (epoch_ms - pts[idx - 1][0]) <= (pts[idx][0] - epoch_ms) else pts[idx]
        # Only apply piecewise shift if reference point is within 2 hours and drift exceeds 15s
        if abs(epoch_ms - cand[0]) <= 7200_000 and abs(cand[1]) > 15.0:
            self.applied = True
            return cand[1]
        return 0.0


def _read_raw_meta_events(meta_paths: List[Path]) -> List[Dict[str, Any]]:
    raw_events: List[Dict[str, Any]] = []
    for mp in meta_paths:
        if not mp.exists():
            continue
        with open(mp, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s:
                    continue
                try:
                    ev = json.loads(s)
                    if isinstance(ev, dict):
                        raw_events.append(ev)
                except json.JSONDecodeError:
                    continue
    return raw_events


def _filter_meta_events_for_session(
    raw_events: List[Dict[str, Any]],
    session_date: date,
    clock_model: _ClockOffsetModel,
    single_file_mode: bool = False,
) -> List[Dict[str, Any]]:
    next_date = session_date + timedelta(days=1)
    d_str = session_date.strftime("%Y-%m-%d")
    nd_str = next_date.strftime("%Y-%m-%d")
    out: List[Dict[str, Any]] = []
    for ev in raw_events:
        ep = _safe_int(ev.get("epoch_ms"), 0)
        sid = str(ev.get("session_id") or "").strip()
        off_s = clock_model.offset_for(ep, sid)
        parsed = _row_to_dz_day_and_sec(ev.get("epoch_ms"), str(ev.get("timestamp_local", "")), clock_offset_s=off_s)
        if parsed is None:
            continue
        s_sec = _map_day_sec_to_session(parsed[0], parsed[1], d_str, nd_str, single_file_mode)
        if s_sec is None:
            continue
        ev_copy = dict(ev)
        ev_copy["sec"] = s_sec
        out.append(ev_copy)
    out.sort(key=lambda e: (int(e.get("sec", 0)), _safe_int(e.get("epoch_ms"), 0)))
    return out


def _load_csv_into(
    csv_path: Path,
    session_date: date,
    data: Dict[str, Dict[str, Any]],
    clock_model: _ClockOffsetModel,
    single_file_mode: bool = False,
) -> None:
    if not csv_path.exists():
        return
    next_date = session_date + timedelta(days=1)
    d_str = session_date.strftime("%Y-%m-%d")
    nd_str = next_date.strftime("%Y-%m-%d")

    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            tid_raw = (row.get("target_id") or "").strip()
            if not tid_raw:
                continue
            sid = (row.get("session_id") or "").strip()
            mono_raw = (row.get("mono_s") or "").strip()
            # Backward-compatible support if 10-column rows were appended to an older 8-column header file
            extra = row.get(None)
            if not sid and isinstance(extra, list) and len(extra) >= 1:
                sid = str(extra[0] or "").strip()
            if not mono_raw and isinstance(extra, list) and len(extra) >= 2:
                mono_raw = str(extra[1] or "").strip()

            ep = _safe_int(row.get("epoch_ms"), 0)
            off_s = clock_model.offset_for(ep, sid)
            parsed = _row_to_dz_day_and_sec(row.get("epoch_ms"), str(row.get("timestamp_local", "")), clock_offset_s=off_s)
            if parsed is None:
                continue
            s_sec = _map_day_sec_to_session(parsed[0], parsed[1], d_str, nd_str, single_file_mode)
            if s_sec is None:
                continue

            tid = LEGACY_TARGET_MAP.get(tid_raw, tid_raw)
            status = (row.get("status") or "").strip()
            rtt_raw = (row.get("rtt_ms") or "").strip()
            ttl_raw = (row.get("ttl") or "").strip()

            if status == "OK" and rtt_raw != "":
                try:
                    rtt_code = int(round(float(rtt_raw) * 10.0))
                except ValueError:
                    rtt_code = RTT_LOCAL_ERR
            elif status == "TIMEOUT":
                rtt_code = RTT_TIMEOUT
            elif status in REMOTE_ICMP_STATUSES:
                rtt_code = RTT_NET_ERR
            else:
                rtt_code = RTT_LOCAL_ERR

            try:
                ttl_val = int(ttl_raw) if ttl_raw != "" else -1
            except ValueError:
                ttl_val = -1

            mono_val = _safe_float(mono_raw, -1.0) if mono_raw != "" else -1.0

            bucket = data.get(tid)
            if bucket is None:
                bucket = {
                    "sec": [],
                    "rtt": [],
                    "ttl": [],
                    "sid": [],
                    "mono": [],
                    "ip": (row.get("ip") or "").strip(),
                }
                data[tid] = bucket

            bucket["sec"].append(s_sec)
            bucket["rtt"].append(rtt_code)
            bucket["ttl"].append(ttl_val)
            bucket["sid"].append(sid)
            bucket["mono"].append(mono_val)


def discover_sessions(logs_dir: Path) -> List[str]:
    """Return sorted evening session start dates (YYYY-MM-DD, noon-to-noon UTC+01:00) present in logs_dir."""
    session_dates: Set[str] = set()
    for csv_path in sorted(logs_dir.glob("ping_*.csv")):
        day_str = csv_path.stem.replace("ping_", "")
        d = _parse_date(day_str)
        if d is None:
            continue
        has_pre_noon = False
        has_post_noon = False
        try:
            with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
                header = f.readline()
                if not header:
                    continue
                first_line = f.readline()
                if first_line:
                    parts = first_line.split(",", 3)
                    p = _row_to_dz_day_and_sec(parts[1] if len(parts) > 1 else "", parts[0])
                    if p:
                        if p[1] < NOON_SEC:
                            has_pre_noon = True
                        else:
                            has_post_noon = True
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 4096))
                tail_lines = [ln for ln in f.read().splitlines() if ln and not ln.startswith("timestamp_local")]
                if tail_lines:
                    parts = tail_lines[-1].split(",", 3)
                    p = _row_to_dz_day_and_sec(parts[1] if len(parts) > 1 else "", parts[0])
                    if p:
                        if p[1] < NOON_SEC:
                            has_pre_noon = True
                        else:
                            has_post_noon = True
        except OSError:
            continue

        if has_post_noon:
            session_dates.add(d.strftime("%Y-%m-%d"))
        if has_pre_noon:
            prev_d = d - timedelta(days=1)
            session_dates.add(prev_d.strftime("%Y-%m-%d"))
    return sorted(session_dates)


def _bernoulli_ll(k: int, n: int) -> float:
    if n <= 0 or k <= 0 or k >= n:
        return 0.0
    p = k / n
    return k * math.log(p) + (n - k) * math.log(1.0 - p)


def _newey_west_lrv(residuals: List[float], max_lag: int = 15) -> Tuple[float, float]:
    """Compute Bartlett / Newey-West long-run variance and variance inflation ratio on residuals."""
    n = len(residuals)
    if n < 4:
        return 1.0, 1.0
    mean_r = sum(residuals) / n
    centered = [x - mean_r for x in residuals]
    gamma0 = sum(x * x for x in centered) / n
    if gamma0 <= 1e-12:
        return 1e-6, 1.0
    L = min(max_lag, max(1, n // 3))
    lrv = gamma0
    for k in range(1, L + 1):
        w = 1.0 - (k / (L + 1.0))
        cov = sum(centered[i] * centered[i - k] for i in range(k, n)) / n
        lrv += 2.0 * w * cov
    # Floor at gamma0 so negatively-correlated noise never underestimates variance
    lrv = max(gamma0, lrv)
    ratio = lrv / gamma0
    return lrv, ratio


def _winsorize(vals: List[float], z: float = 3.0) -> List[float]:
    """Clip extreme outliers (such as 40s periodic +100ms pulses) using median +/- z * MAD."""
    if len(vals) < 5:
        return list(vals)
    med = statistics.median(vals)
    abs_dev = [abs(x - med) for x in vals]
    mad = statistics.median(abs_dev)
    scale = max(1.0, 1.4826 * mad)
    lo = med - z * scale
    hi = med + z * scale
    return [min(hi, max(lo, x)) for x in vals]


def _best_rtt_split_idx(vals: List[float], direction: str, min_delta: float, margin: int = 3) -> Optional[int]:
    """Find split index minimizing L1 absolute deviation (median-based, pulse-immune)."""
    n = len(vals)
    if n < 2 * margin + 2:
        return None
    best_i: Optional[int] = None
    best_cost = float("inf")
    for i in range(margin, n - margin):
        left = vals[:i]
        right = vals[i:]
        m1 = statistics.median(left)
        m2 = statistics.median(right)
        diff = (m2 - m1) if direction == "entry" else (m1 - m2)
        if diff < min_delta:
            continue
        cost = sum(abs(x - m1) for x in left) + sum(abs(x - m2) for x in right)
        if cost < best_cost:
            best_cost = cost
            best_i = i
    return best_i


def _moving_block_bootstrap_split(
    mins: List[int],
    vals: List[float],
    direction: str,
    min_delta: float,
    block_len: int = 5,
    n_boot: int = 120,
) -> Optional[Tuple[int, int]]:
    """5-minute residual moving-block bootstrap to obtain an autocorrelation-aware window [lo_s, hi_s]."""
    n = len(vals)
    if n < 10:
        return None
    base_idx = _best_rtt_split_idx(vals, direction, min_delta, margin=3)
    if base_idx is None:
        return None
    m1 = statistics.median(vals[:base_idx])
    m2 = statistics.median(vals[base_idx:])
    res = [vals[i] - (m1 if i < base_idx else m2) for i in range(n)]
    b_len = max(2, min(block_len, n // 3))
    rng = random.Random(42)
    boot_secs: List[int] = []
    for _ in range(n_boot):
        syn_res: List[float] = []
        while len(syn_res) < n:
            st = rng.randint(0, n - b_len)
            syn_res.extend(res[st : st + b_len])
        syn = [(m1 if i < base_idx else m2) + syn_res[i] for i in range(n)]
        bi = _best_rtt_split_idx(syn, direction, min_delta * 0.7, margin=3)
        if bi is not None:
            boot_secs.append(mins[bi] * 60)
    if len(boot_secs) < 10:
        return None
    boot_secs.sort()
    lo = int(round(percentile([float(x) for x in boot_secs], 5.0) or boot_secs[0]))
    hi = int(round(percentile([float(x) for x in boot_secs], 95.0) or boot_secs[-1]))
    return lo, hi


def _best_loss_split_idx(
    losts: List[int],
    sents: List[int],
    direction: str,
    min_delta: float = 0.02,
    margin: int = 3,
) -> Tuple[Optional[int], float, float]:
    """Find split maximizing binomial log-likelihood over 1-minute count bins."""
    n = len(losts)
    if n < 2 * margin + 2:
        return None, 0.0, 0.0
    k_tot = sum(losts)
    n_tot = sum(sents)
    if n_tot < 60 or k_tot < 3:
        return None, 0.0, 0.0
    ll_null = _bernoulli_ll(k_tot, n_tot)
    best_i: Optional[int] = None
    best_ll = -1e18
    k1 = 0
    n1 = 0
    for i in range(n - margin):
        k1 += losts[i]
        n1 += sents[i]
        if i + 1 < margin:
            continue
        k2 = k_tot - k1
        n2 = n_tot - n1
        if n1 < 30 or n2 < 30:
            continue
        p1 = k1 / n1
        p2 = k2 / n2
        diff = (p2 - p1) if direction == "entry" else (p1 - p2)
        if diff < min_delta:
            continue
        ll = _bernoulli_ll(k1, n1) + _bernoulli_ll(k2, n2)
        if ll > best_ll:
            best_ll = ll
            best_i = i + 1
    return best_i, best_ll, ll_null


def _empirical_ramp_span(
    mins: List[int],
    series: List[float],
    pre_level: float,
    post_level: float,
    direction: str,
    center_idx: int,
) -> Optional[Tuple[int, int]]:
    """Compute empirical 10%-90% crossing span on a 3-minute smoothed series (no artificial 600s cap)."""
    n = len(series)
    if n < 6:
        return None
    diff = (post_level - pre_level) if direction == "entry" else (pre_level - post_level)
    if diff <= 0:
        return None
    sm: List[float] = []
    for i in range(n):
        sl = series[max(0, i - 1) : min(n, i + 2)]
        sm.append(statistics.median(sl))

    if direction == "entry":
        lvl10 = pre_level + 0.15 * diff
        lvl90 = pre_level + 0.85 * diff
        # Walk left from center to find last point <= lvl10, walk right to find first >= lvl90
        i_start = center_idx
        while i_start > 0 and sm[i_start] > lvl10:
            i_start -= 1
        i_end = center_idx
        while i_end < n - 1 and sm[i_end] < lvl90:
            i_end += 1
    else:
        lvl90 = post_level + 0.85 * diff
        lvl10 = post_level + 0.15 * diff
        i_start = center_idx
        while i_start > 0 and sm[i_start] < lvl90:
            i_start -= 1
        i_end = center_idx
        while i_end < n - 1 and sm[i_end] > lvl10:
            i_end += 1

    if i_end <= i_start:
        return None
    return mins[i_start] * 60, mins[i_end] * 60


def _detect_target_segments(
    secs: List[int],
    rtts_code: List[int],
    ttls: List[int],
    sids: List[str],
    dirty_secs: Set[int],
    restart_secs: List[int],
    ttl_event_secs: List[int],
) -> Tuple[List[Tuple[int, int]], List[Dict[str, Any]]]:
    """Split clean target timeline into continuous segments at gaps >60s, restarts, or sustained TTL shifts."""
    clean_pts: List[Tuple[int, int, int, str]] = []
    for s, r, t, sid in zip(secs, rtts_code, ttls, sids):
        if s in dirty_secs or r == RTT_LOCAL_ERR:
            continue
        clean_pts.append((s, r, t, sid))

    if not clean_pts:
        return [], []

    boundaries: List[Dict[str, Any]] = []
    split_indices: List[int] = [0]
    last_stable_ttl: Optional[int] = None
    ttl_streak_val: Optional[int] = None
    ttl_streak_cnt = 0
    ttl_streak_idx = 0

    for idx in range(len(clean_pts)):
        s, r, t, sid = clean_pts[idx]
        if idx > 0:
            prev_s, _, _, prev_sid = clean_pts[idx - 1]
            reason: Optional[str] = None
            if (s - prev_s) > 60:
                reason = "gap"
            elif sid and prev_sid and sid != prev_sid:
                reason = "restart"
            else:
                # Check if any recorded session_start occurred strictly between prev_s and s
                for rs in restart_secs:
                    if prev_s < rs <= s:
                        reason = "restart"
                        break
            if reason is not None:
                if split_indices[-1] != idx:
                    split_indices.append(idx)
                    boundaries.append(
                        {
                            "sec": s,
                            "hms": session_sec_to_hms(s),
                            "gap_s": s - prev_s,
                            "reason": reason,
                        }
                    )
                last_stable_ttl = None
                ttl_streak_val = None
                ttl_streak_cnt = 0

        if r >= 0 and t > 0:
            if last_stable_ttl is None:
                last_stable_ttl = t
            elif t != last_stable_ttl:
                if ttl_streak_val == t:
                    ttl_streak_cnt += 1
                else:
                    ttl_streak_val = t
                    ttl_streak_cnt = 1
                    ttl_streak_idx = idx
                # Sustained TTL shift (>= 10 consecutive OK replies at new TTL) splits segment
                if ttl_streak_cnt >= 10:
                    if split_indices[-1] < ttl_streak_idx:
                        split_indices.append(ttl_streak_idx)
                        bs = clean_pts[ttl_streak_idx][0]
                        boundaries.append(
                            {
                                "sec": bs,
                                "hms": session_sec_to_hms(bs),
                                "gap_s": 0,
                                "reason": "ttl_shift",
                                "old_ttl": last_stable_ttl,
                                "new_ttl": t,
                            }
                        )
                    last_stable_ttl = t
                    ttl_streak_val = None
                    ttl_streak_cnt = 0
            else:
                ttl_streak_val = None
                ttl_streak_cnt = 0

    segments: List[Tuple[int, int]] = []
    for k, st_i in enumerate(split_indices):
        en_i = (split_indices[k + 1] - 1) if (k + 1 < len(split_indices)) else (len(clean_pts) - 1)
        if en_i >= st_i:
            segments.append((clean_pts[st_i][0], clean_pts[en_i][0]))
    return segments, boundaries


def estimate_transition(
    secs: List[int],
    rtts_code: List[int],
    dirty_secs: Set[int],
    approx_sec: int,
    direction: str,
    baseline_ms: float,
    seg_bounds: Optional[Tuple[int, int]] = None,
    clock_offset_floor_s: int = 0,
    route_shift_secs: Optional[List[int]] = None,
) -> Optional[Dict[str, Any]]:
    """Estimate an autocorrelation-safe Descriptive Transition Window strictly inside one segment.

    Uses 1-minute rolling medians (immune to 40s periodic pulses), Bartlett / Newey-West
    long-run variance and overdispersed count quasi-likelihood (rejecting when N_eff < 15 or
    adjusted delta_BIC <= 12), empirical 10-90% ramp spans, 5-minute block bootstrap windows,
    non-zero floor max(15s, |clock_offset_s|) (60s for loss-only), and route-shift tagging.
    """
    # Search window up to +/- 30 min around approx_sec, strictly clipped to current segment
    lo = approx_sec - 1800
    hi = approx_sec + 1800
    if seg_bounds is not None:
        lo = max(lo, seg_bounds[0])
        hi = min(hi, seg_bounds[1])

    idx_l = bisect.bisect_left(secs, lo)
    idx_r = bisect.bisect_right(secs, hi)

    sub_s: List[int] = []
    sub_r: List[int] = []
    for s, r in zip(secs[idx_l:idx_r], rtts_code[idx_l:idx_r]):
        if s in dirty_secs or r == RTT_LOCAL_ERR:
            continue
        sub_s.append(s)
        sub_r.append(r)

    if len(sub_s) < 90:
        return None

    # Build 1-minute bins strictly inside this clipped segment window
    by_min: Dict[int, List[int]] = defaultdict(list)
    for s, r in zip(sub_s, sub_r):
        by_min[s // 60].append(r)

    min_keys = sorted(by_min.keys())
    if len(min_keys) < 10:
        return None

    mins_rtt: List[int] = []
    meds_rtt: List[float] = []
    mins_loss: List[int] = []
    lost_counts: List[int] = []
    sent_counts: List[int] = []

    for m in min_keys:
        vals = by_min[m]
        sent = len(vals)
        if sent < 10:
            continue
        lost = sum(1 for v in vals if v in (RTT_TIMEOUT, RTT_NET_ERR))
        mins_loss.append(m)
        lost_counts.append(lost)
        sent_counts.append(sent)
        ok_ms = [v / 10.0 for v in vals if v >= 0]
        if len(ok_ms) >= 5:
            mins_rtt.append(m)
            meds_rtt.append(statistics.median(ok_ms))

    step_floor_rtt = max(15, int(math.ceil(abs(clock_offset_floor_s))))
    step_floor_loss = max(60, int(math.ceil(abs(clock_offset_floor_s))))

    est_sec: Optional[int] = None
    win_lo_sec = 0
    win_hi_sec = 0
    delta_bic = 0.0
    n_eff_out = 0.0
    model_shape = ""
    ramp_span_s: Optional[int] = None

    # --- Channel 1: Robust Median-Based RTT Transition ---
    rtt_trigger = max(4.5, 0.12 * baseline_ms)
    rtt_step_min = max(4.0, 0.10 * baseline_ms)

    if len(meds_rtt) >= 10:
        tail_n = max(3, min(6, len(meds_rtt) // 4))
        pre_med = statistics.median(meds_rtt[:tail_n])
        post_med = statistics.median(meds_rtt[-tail_n:])
        rtt_delta = (post_med - pre_med) if direction == "entry" else (pre_med - post_med)

        if rtt_delta >= rtt_trigger:
            split_i = _best_rtt_split_idx(meds_rtt, direction, rtt_step_min, margin=3)
            if split_i is not None:
                left_vals = _winsorize(meds_rtt[:split_i])
                right_vals = _winsorize(meds_rtt[split_i:])
                m1 = statistics.median(left_vals)
                m2 = statistics.median(right_vals)
                d_mu = abs(m2 - m1)

                res_l = [x - m1 for x in left_vals]
                res_r = [x - m2 for x in right_vals]
                lrv_l, ratio_l = _newey_west_lrv(res_l, max_lag=15)
                lrv_r, ratio_r = _newey_west_lrv(res_r, max_lag=15)

                # Also check 1 Hz residual autocorrelation inside the pre/post halves (more conservative wins)
                split_s_coarse = mins_rtt[split_i] * 60
                ok_pre_1hz = [r / 10.0 - m1 for s, r in zip(sub_s, sub_r) if r >= 0 and s < split_s_coarse]
                ok_post_1hz = [r / 10.0 - m2 for s, r in zip(sub_s, sub_r) if r >= 0 and s >= split_s_coarse]
                # Downsample 1Hz to max 600 points per side for fast Bartlett check
                if len(ok_pre_1hz) > 600:
                    ok_pre_1hz = ok_pre_1hz[-600:]
                if len(ok_post_1hz) > 600:
                    ok_post_1hz = ok_post_1hz[:600]
                _, r1hz_l = _newey_west_lrv(_winsorize(ok_pre_1hz), max_lag=15) if len(ok_pre_1hz) >= 30 else (1.0, 1.0)
                _, r1hz_r = _newey_west_lrv(_winsorize(ok_post_1hz), max_lag=15) if len(ok_post_1hz) >= 30 else (1.0, 1.0)

                n_eff_1hz = (len(ok_pre_1hz) / max(1.0, r1hz_l)) + (len(ok_post_1hz) / max(1.0, r1hz_r))
                n_eff_min = (len(left_vals) / max(1.0, ratio_l)) + (len(right_vals) / max(1.0, ratio_r))
                # For short windows (e.g. 12-min synthetic step tests), 1Hz N_eff governs sample sufficiency;
                # for minute-scale wandering, minute-level LRV governs the standard error!
                n_eff = max(n_eff_min, min(n_eff_1hz, float(len(meds_rtt)) * 4.0))

                se2 = (max(0.25, lrv_l) / max(1, len(left_vals))) + (max(0.25, lrv_r) / max(1, len(right_vals)))
                wald = (d_mu * d_mu) / max(1e-6, se2)
                cand_bic = wald - 3.0 * math.log(max(3.0, n_eff))

                if n_eff >= 15.0 and cand_bic > 12.0:
                    delta_bic = cand_bic
                    n_eff_out = round(n_eff, 1)
                    ramp_pair = _empirical_ramp_span(mins_rtt, meds_rtt, m1, m2, direction, split_i)
                    if ramp_pair is not None and (ramp_pair[1] - ramp_pair[0]) >= 180:
                        model_shape = "rtt_ramp"
                        win_lo_sec, win_hi_sec = ramp_pair
                        ramp_span_s = win_hi_sec - win_lo_sec
                        est_sec = (win_lo_sec + win_hi_sec) // 2
                    else:
                        model_shape = "rtt_step"
                        # Refine center timestamp to 1-second resolution inside +/-120s around split_s_coarse
                        ref_pts = [
                            (s, r / 10.0)
                            for s, r in zip(sub_s, sub_r)
                            if r >= 0 and (split_s_coarse - 120) <= s <= (split_s_coarse + 120)
                        ]
                        refined_sec = split_s_coarse
                        if len(ref_pts) >= 40:
                            r_vals = _winsorize([p[1] for p in ref_pts])
                            r_secs = [p[0] for p in ref_pts]
                            best_cost = float("inf")
                            best_rs = split_s_coarse
                            for k in range(15, len(r_vals) - 15):
                                c = sum(abs(x - m1) for x in r_vals[:k]) + sum(abs(x - m2) for x in r_vals[k:])
                                if c < best_cost:
                                    best_cost = c
                                    best_rs = r_secs[k]
                            refined_sec = best_rs

                        est_sec = refined_sec
                        boot = _moving_block_bootstrap_split(mins_rtt, meds_rtt, direction, rtt_step_min, block_len=5, n_boot=120)
                        if boot is not None:
                            win_lo_sec = min(boot[0], est_sec - step_floor_rtt)
                            win_hi_sec = max(boot[1], est_sec + step_floor_rtt)
                        else:
                            win_lo_sec = est_sec - step_floor_rtt
                            win_hi_sec = est_sec + step_floor_rtt

    # --- Channel 2: Overdispersed Loss Transition (runs independently whenever RTT found no shift) ---
    if est_sec is None and len(mins_loss) >= 10:
        split_i, best_ll, ll_null = _best_loss_split_idx(lost_counts, sent_counts, direction, min_delta=0.02, margin=3)
        if split_i is not None:
            k1 = sum(lost_counts[:split_i])
            n1 = sum(sent_counts[:split_i])
            k2 = sum(lost_counts[split_i:])
            n2 = sum(sent_counts[split_i:])
            p1 = k1 / max(1, n1)
            p2 = k2 / max(1, n2)

            # Pearson overdispersion across 1-minute bins
            chi2 = 0.0
            df = max(1, len(mins_loss) - 2)
            rates_l: List[float] = []
            rates_r: List[float] = []
            for idx_m, (km, nm) in enumerate(zip(lost_counts, sent_counts)):
                pm = p1 if idx_m < split_i else p2
                exp_v = nm * pm * (1.0 - pm)
                if exp_v > 1e-6:
                    chi2 += ((km - nm * pm) ** 2) / exp_v
                if idx_m < split_i:
                    rates_l.append(km / max(1, nm) - p1)
                else:
                    rates_r.append(km / max(1, nm) - p2)
            phi_pearson = max(1.0, chi2 / df)
            _, ratio_l = _newey_west_lrv(rates_l, max_lag=15)
            _, ratio_r = _newey_west_lrv(rates_r, max_lag=15)
            phi_eff = phi_pearson * max(ratio_l, ratio_r)

            n_eff_loss = (len(rates_l) / max(1.0, ratio_l)) + (len(rates_r) / max(1.0, ratio_r))
            # For 1Hz Bernoulli with minute bins, effective independent samples scale with total probes / phi_eff
            n_eff_probes = (n1 + n2) / max(1.0, phi_eff * 15.0)
            n_eff = max(n_eff_loss, min(n_eff_probes, float(len(mins_loss)) * 4.0))

            cand_bic = (2.0 * (best_ll - ll_null) / max(1.0, phi_eff)) - 2.0 * math.log(max(3.0, n_eff))
            if n_eff >= 15.0 and cand_bic > 12.0:
                delta_bic = cand_bic
                n_eff_out = round(n_eff, 1)
                loss_series = [km / max(1, nm) for km, nm in zip(lost_counts, sent_counts)]
                ramp_pair = _empirical_ramp_span(mins_loss, loss_series, p1, p2, direction, split_i)
                if ramp_pair is not None and (ramp_pair[1] - ramp_pair[0]) >= 240:
                    model_shape = "loss_ramp"
                    win_lo_sec, win_hi_sec = ramp_pair
                    ramp_span_s = win_hi_sec - win_lo_sec
                    est_sec = (win_lo_sec + win_hi_sec) // 2
                else:
                    model_shape = "loss_step"
                    est_sec = mins_loss[split_i] * 60
                    # 5-minute moving-block bootstrap on minute loss rates
                    boot = _moving_block_bootstrap_split(
                        mins_loss,
                        [x * 100.0 for x in loss_series],
                        direction,
                        min_delta=2.0,
                        block_len=5,
                        n_boot=120,
                    )
                    if boot is not None:
                        win_lo_sec = min(boot[0], est_sec - step_floor_loss)
                        win_hi_sec = max(boot[1], est_sec + step_floor_loss)
                    else:
                        win_lo_sec = est_sec - step_floor_loss
                        win_hi_sec = est_sec + step_floor_loss

    if est_sec is None:
        return None

    # Clamp window to segment bounds while guaranteeing non-zero floor width
    if seg_bounds is not None:
        win_lo_sec = max(seg_bounds[0], win_lo_sec)
        win_hi_sec = min(seg_bounds[1], win_hi_sec)
    if win_hi_sec <= win_lo_sec:
        win_lo_sec = est_sec - step_floor_rtt
        win_hi_sec = est_sec + step_floor_rtt

    confounded = False
    if route_shift_secs:
        for rs in route_shift_secs:
            if (win_lo_sec - 300) <= rs <= (win_hi_sec + 300):
                confounded = True
                break

    def _win_summary(a_s: int, b_s: int) -> Tuple[Optional[float], float]:
        i0 = bisect.bisect_left(sub_s, a_s)
        i1 = bisect.bisect_right(sub_s, b_s)
        sl = sub_r[i0:i1]
        if not sl:
            return None, 0.0
        ok_v = [r / 10.0 for r in sl if r >= 0]
        lost_v = sum(1 for r in sl if r in (RTT_TIMEOUT, RTT_NET_ERR))
        med = round(statistics.median(ok_v), 1) if ok_v else None
        lp = round(lost_v / len(sl) * 100.0, 2)
        return med, lp

    b_med, b_loss = _win_summary(est_sec - 180, est_sec)
    a_med, a_loss = _win_summary(est_sec, est_sec + 180)

    return {
        "est_sec": est_sec,
        "est_hms": session_sec_to_hms(est_sec),
        "win_lo_sec": win_lo_sec,
        "win_hi_sec": win_hi_sec,
        "win_lo_hms": session_sec_to_hms(win_lo_sec),
        "win_hi_hms": session_sec_to_hms(win_hi_sec),
        "win_width_s": win_hi_sec - win_lo_sec,
        # Backward-compatible JSON field aliases (UI displays as Descriptive Transition Window, NEVER 95% CI)
        "ci_lo_sec": win_lo_sec,
        "ci_hi_sec": win_hi_sec,
        "ci_lo_hms": session_sec_to_hms(win_lo_sec),
        "ci_hi_hms": session_sec_to_hms(win_hi_sec),
        "ci_width_s": win_hi_sec - win_lo_sec,
        "model_shape": model_shape,
        "ramp_width_s": ramp_span_s,
        "ramp_span_s": ramp_span_s,
        "delta_bic": round(delta_bic, 1),
        "n_eff": n_eff_out,
        "confounded_by_route_shift": confounded,
        "before_avg_ms": b_med,
        "after_avg_ms": a_med,
        "before_med_ms": b_med,
        "after_med_ms": a_med,
        "before_loss_pct": b_loss,
        "after_loss_pct": a_loss,
    }


def compute_minute_buckets(
    secs: List[int],
    rtts_code: List[int],
    dirty_secs: Set[int],
    segments: Optional[List[Tuple[int, int]]] = None,
) -> List[Dict[str, Any]]:
    """Aggregate per-second probes into 1-minute robust stats excluding local/OS-error seconds."""
    by_min: Dict[int, List[int]] = defaultdict(list)
    for s, r in zip(secs, rtts_code):
        if s in dirty_secs or r == RTT_LOCAL_ERR:
            continue
        by_min[s // 60].append(r)

    def _seg_for_sec(sec_val: int) -> int:
        if not segments:
            return 0
        for idx, (a, b) in enumerate(segments):
            if a <= sec_val <= b:
                return idx
        return -1

    buckets: List[Dict[str, Any]] = []
    for m in sorted(by_min.keys()):
        vals = by_min[m]
        sent = len(vals)
        ok_ms = sorted(v / 10.0 for v in vals if v >= 0)
        lost = sum(1 for v in vals if v in (RTT_TIMEOUT, RTT_NET_ERR))
        loss_pct = (lost / sent * 100.0) if sent else 0.0
        avg_ms = (sum(ok_ms) / len(ok_ms)) if ok_ms else None
        med_ms = statistics.median(ok_ms) if ok_ms else None
        p95_ms = percentile(ok_ms, 95.0) if ok_ms else None
        max_ms = ok_ms[-1] if ok_ms else None
        buckets.append(
            {
                "min": m,
                "sec": m * 60,
                "seg": _seg_for_sec(m * 60 + 30),
                "sent": sent,
                "lost": lost,
                "loss_pct": round(loss_pct, 2),
                "med": round(med_ms, 1) if med_ms is not None else None,
                "avg": round(avg_ms, 1) if avg_ms is not None else None,
                "p95": round(p95_ms, 1) if p95_ms is not None else None,
                "max": round(max_ms, 1) if max_ms is not None else None,
            }
        )
    return buckets


def estimate_baseline(secs: List[int], rtts_code: List[int], dirty_secs: Set[int]) -> Optional[float]:
    """Estimate clean off-peak baseline RTT (ms), preferring 02:00-17:59 (fallback >=23:30 on short evening sessions)."""
    offpeak = [
        r / 10.0
        for s, r in zip(secs, rtts_code)
        if r >= 0 and s not in dirty_secs and (s < 6 * 3600 or s >= 14 * 3600)
    ]
    if len(offpeak) >= 60:
        offpeak.sort()
        return round(percentile(offpeak, 25.0) or offpeak[0], 1)
    late_fallback = [
        r / 10.0
        for s, r in zip(secs, rtts_code)
        if r >= 0 and s not in dirty_secs and (s < 6 * 3600 or s >= 11 * 3600 + 1800)
    ]
    if len(late_fallback) >= 60:
        late_fallback.sort()
        return round(percentile(late_fallback, 25.0) or late_fallback[0], 1)
    all_ok = sorted(r / 10.0 for s, r in zip(secs, rtts_code) if r >= 0 and s not in dirty_secs)
    if not all_ok:
        return None
    return round(percentile(all_ok, 20.0) or all_ok[0], 1)


def detect_target_transitions(
    secs: List[int],
    rtts_code: List[int],
    dirty_secs: Set[int],
    buckets: List[Dict[str, Any]],
    baseline_ms: Optional[float],
    segments: Optional[List[Tuple[int, int]]] = None,
    clock_offset_floor_s: int = 0,
    route_shift_secs: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Identify sustained degradation windows strictly within continuous segments with left-censoring."""
    if not buckets or baseline_ms is None:
        return {
            "degraded_minutes": 0,
            "windows": [],
            "primary_entry": None,
            "primary_exit": None,
            "entry_status": "NONE",
            "exit_status": "NONE",
        }

    rtt_thresh = baseline_ms + max(6.0, 0.14 * baseline_ms)
    segs = segments if segments else [(buckets[0]["sec"], buckets[-1]["sec"] + 59)]

    # Group buckets by continuous segment index
    by_seg: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    for b in buckets:
        seg_id = int(b.get("seg", 0))
        if seg_id >= 0:
            by_seg[seg_id].append(b)

    windows: List[Dict[str, Any]] = []
    any_left_censored = False
    any_right_censored = False

    for seg_id in sorted(by_seg.keys()):
        sb = by_seg[seg_id]
        if len(sb) < 3:
            continue
        seg_bounds = segs[seg_id] if 0 <= seg_id < len(segs) else (sb[0]["sec"], sb[-1]["sec"] + 59)

        # Use 1-minute MEDIAN RTT (immune to 40s periodic pulses!) OR sustained packet loss
        raw_deg: List[bool] = []
        for b in sb:
            loss_deg = (b["lost"] >= 3) or (b["lost"] >= 2 and b["loss_pct"] >= 3.5)
            rtt_ref = b["med"] if b.get("med") is not None else b["avg"]
            rtt_deg = (rtt_ref is not None) and (rtt_ref >= rtt_thresh)
            raw_deg.append(loss_deg or rtt_deg)

        n = len(sb)
        smooth_deg = [False] * n
        for i in range(n):
            lo = max(0, i - 1)
            hi = min(n, i + 2)
            sl = raw_deg[lo:hi]
            smooth_deg[i] = sum(sl) >= (len(sl) // 2 + 1)

        spans: List[Tuple[int, int]] = []
        in_span = False
        s_idx = 0
        for i, flag in enumerate(smooth_deg):
            if flag and not in_span:
                in_span = True
                s_idx = i
            elif not flag and in_span:
                in_span = False
                if (i - s_idx) >= 3:
                    spans.append((s_idx, i - 1))
        if in_span and (n - s_idx) >= 3:
            spans.append((s_idx, n - 1))

        merged: List[Tuple[int, int]] = []
        for sp in spans:
            if merged and (sb[sp[0]]["min"] - sb[merged[-1][1]]["min"]) <= 5:
                merged[-1] = (merged[-1][0], sp[1])
            else:
                merged.append(sp)

        for a, b in merged:
            entry_min = sb[a]["min"]
            exit_min = sb[b]["min"] + 1
            # Left-censoring guard: require >= 10 clean pre-degradation minutes inside the SAME segment!
            pre_clean_mins = sum(1 for k in range(0, a) if not smooth_deg[k])
            post_clean_mins = sum(1 for k in range(b + 1, n) if not smooth_deg[k])
            left_censored = (a < 10) or (pre_clean_mins < 8)
            right_censored = ((n - 1 - b) < 8) or (post_clean_mins < 6)

            if left_censored:
                any_left_censored = True
            if right_censored:
                any_right_censored = True

            has_pre = (not left_censored) and a > 0 and (sb[a]["min"] - sb[a - 1]["min"]) <= 2
            has_post = (not right_censored) and b < (n - 1) and (sb[b + 1]["min"] - sb[b]["min"]) <= 2

            entry_detail = (
                estimate_transition(
                    secs,
                    rtts_code,
                    dirty_secs,
                    entry_min * 60,
                    "entry",
                    baseline_ms,
                    seg_bounds=seg_bounds,
                    clock_offset_floor_s=clock_offset_floor_s,
                    route_shift_secs=route_shift_secs,
                )
                if has_pre
                else None
            )
            exit_detail = (
                estimate_transition(
                    secs,
                    rtts_code,
                    dirty_secs,
                    exit_min * 60,
                    "exit",
                    baseline_ms,
                    seg_bounds=seg_bounds,
                    clock_offset_floor_s=clock_offset_floor_s,
                    route_shift_secs=route_shift_secs,
                )
                if has_post
                else None
            )

            span_buckets = sb[a : b + 1]
            meds = [x["med"] for x in span_buckets if x.get("med") is not None]
            peak_med = round(statistics.median(meds), 1) if meds else None
            peak_loss = round(
                sum(x["lost"] for x in span_buckets) / max(1, sum(x["sent"] for x in span_buckets)) * 100.0, 2
            )

            windows.append(
                {
                    "seg_id": seg_id,
                    "start_min": entry_min,
                    "end_min": exit_min,
                    "duration_min": exit_min - entry_min,
                    "left_censored": left_censored,
                    "right_censored": right_censored,
                    "peak_med_ms": peak_med,
                    "peak_avg_ms": peak_med,
                    "peak_loss_pct": peak_loss,
                    "entry": entry_detail,
                    "exit": exit_detail,
                }
            )

    primary = max(windows, key=lambda w: w["duration_min"]) if windows else None
    primary_entry = primary["entry"] if primary else None
    primary_exit = primary["exit"] if primary else None
    if primary_entry is None:
        cand_entries = [w["entry"] for w in windows if w["entry"] is not None and w["duration_min"] >= 5]
        if cand_entries:
            primary_entry = cand_entries[0]

    min_exit_sec = primary_entry["est_sec"] if primary_entry is not None else -1
    if primary_exit is not None and primary_exit["est_sec"] <= min_exit_sec:
        primary_exit = None
    if primary_exit is None:
        cand_exits = [
            w["exit"]
            for w in windows
            if w["exit"] is not None and w["end_min"] >= 540 and w["exit"]["est_sec"] > min_exit_sec
        ]
        if cand_exits:
            primary_exit = cand_exits[-1]
        else:
            all_exits = [
                w["exit"]
                for w in windows
                if w["exit"] is not None and w["exit"]["est_sec"] > min_exit_sec
            ]
            if all_exits:
                primary_exit = all_exits[-1]

    last_seg_id = max(by_seg.keys()) if by_seg else 0
    last_seg_right_censored = any(w["right_censored"] and w["seg_id"] == last_seg_id for w in windows)
    entry_status = "DETECTED" if primary_entry else ("LEFT_CENSORED" if (windows and any_left_censored) else "NONE")
    exit_status = "DETECTED" if primary_exit else ("RIGHT_CENSORED" if last_seg_right_censored else "NONE")

    return {
        "degraded_minutes": sum(w["duration_min"] for w in windows),
        "rtt_threshold_ms": round(rtt_thresh, 1),
        "windows": windows,
        "primary_entry": primary_entry,
        "primary_exit": primary_exit,
        "entry_status": entry_status,
        "exit_status": exit_status,
    }


def compute_sliding_worst_hour(
    clean_secs: List[int],
    clean_rtts: List[int],
    window_start_s: int = WORST_HOUR_START_S,
    window_end_s: int = WORST_HOUR_END_S,
) -> Optional[Dict[str, Any]]:
    """Find worst sliding 60-min window (5-min stride) in [18:00, 02:00] ranked by (loss_pct, p95_ms)."""
    if not clean_secs:
        return None
    # Group clean samples into 1-minute buckets inside [window_start_s, window_end_s)
    min_tot: Dict[int, int] = defaultdict(int)
    min_drops: Dict[int, int] = defaultdict(int)
    min_ok: Dict[int, List[float]] = defaultdict(list)
    for s, r in zip(clean_secs, clean_rtts):
        if not (window_start_s <= s < window_end_s):
            continue
        m = s // 60
        min_tot[m] += 1
        if r >= 0:
            min_ok[m].append(r / 10.0)
        elif r in (RTT_TIMEOUT, RTT_NET_ERR):
            min_drops[m] += 1

    if len(min_tot) < WORST_HOUR_MIN_VALID_MINS:
        return None

    best_key: Optional[Tuple[float, float]] = None
    best_win: Optional[Dict[str, Any]] = None
    for w0 in range(window_start_s, window_end_s - WORST_HOUR_LEN_S + 1, WORST_HOUR_STRIDE_S):
        w1 = w0 + WORST_HOUR_LEN_S
        m0 = w0 // 60
        m1 = w1 // 60
        valid_mins = 0
        tot = 0
        drops = 0
        ok_vals: List[float] = []
        for m in range(m0, m1):
            cnt = min_tot.get(m, 0)
            if cnt >= 10:
                valid_mins += 1
                tot += cnt
                drops += min_drops.get(m, 0)
                ok_vals.extend(min_ok.get(m, ()))
        if valid_mins < WORST_HOUR_MIN_VALID_MINS or tot == 0:
            continue
        loss_pct = round((drops / tot) * 100.0, 2)
        ok_vals.sort()
        p95 = round(percentile(ok_vals, 95.0), 1) if ok_vals else 0.0
        med = round(statistics.median(ok_vals), 1) if ok_vals else None
        key = (loss_pct, p95)
        if best_key is None or key > best_key:
            best_key = key
            best_win = {
                "start_sec": w0,
                "end_sec": w1,
                "window_hms": f"{session_sec_to_hms(w0)[:5]}–{session_sec_to_hms(w1)[:5]}",
                "loss_pct": loss_pct,
                "p95_ms": p95 if ok_vals else None,
                "med_ms": med,
                "valid_mins": valid_mins,
            }
    return best_win


CORRIDOR_META: Tuple[Tuple[str, str, str], ...] = (
    ("es_madrid", "ES", "مدريد — إسبانيا"),
    ("fr_paris", "FR", "باريس — فرنسا"),
    ("de_frankfurt", "DE", "فرانكفورت — ألمانيا"),
    ("nl_amsterdam", "NL", "أمستردام — هولندا"),
    ("uk_london", "UK", "لندن — بريطانيا"),
)


def compute_aggregate_eu_worst_hour(
    targets_report: Dict[str, Dict[str, Any]],
    window_start_s: int = WORST_HOUR_START_S,
    window_end_s: int = WORST_HOUR_END_S,
) -> Optional[Dict[str, Any]]:
    """Headline untrimmed aggregate EU worst sliding 60-min window across active non-dead EU final targets.

    Dead target intervals are already excluded upstream via eff_dirty before bucket generation,
    so no one-sided outlier trimming is applied (prevents hiding single-corridor or endpoint collapses).
    Also reports the single worst EU endpoint alongside the untrimmed aggregate.
    """
    eu_trs = [tr for tr in targets_report.values() if tr.get("layer") == "eu_final" and tr.get("buckets")]
    if not eu_trs:
        return None
    per_min_losses: Dict[int, List[float]] = defaultdict(list)
    per_min_p95: Dict[int, List[float]] = defaultdict(list)
    for tr in eu_trs:
        for b in tr.get("buckets", []):
            s = _safe_int(b.get("sec"), -1)
            if not (window_start_s <= s < window_end_s):
                continue
            m = s // 60
            if _safe_int(b.get("sent"), 0) >= 10:
                per_min_losses[m].append(_safe_float(b.get("loss_pct"), 0.0))
                if b.get("p95") is not None:
                    per_min_p95[m].append(_safe_float(b.get("p95"), 0.0))
                elif b.get("med") is not None:
                    per_min_p95[m].append(_safe_float(b.get("med"), 0.0))

    if len(per_min_losses) < WORST_HOUR_MIN_VALID_MINS:
        return None

    # Identify worst single EU endpoint across the session's worst sliding hour
    worst_ep: Optional[Tuple[Tuple[float, float], str, Dict[str, Any]]] = None
    for tr in eu_trs:
        wph = tr.get("worst_peak_hour")
        if not wph:
            continue
        k = (float(wph.get("loss_pct", 0.0)), float(wph.get("p95_ms") or 0.0))
        if worst_ep is None or k > worst_ep[0]:
            worst_ep = (k, str(tr["id"]), wph)

    best_key: Optional[Tuple[float, float]] = None
    best_win: Optional[Dict[str, Any]] = None
    for w0 in range(window_start_s, window_end_s - WORST_HOUR_LEN_S + 1, WORST_HOUR_STRIDE_S):
        w1 = w0 + WORST_HOUR_LEN_S
        m0 = w0 // 60
        m1 = w1 // 60
        m_losses: List[float] = []
        m_p95s: List[float] = []
        for m in range(m0, m1):
            ls = per_min_losses.get(m, ())
            if not ls:
                continue
            m_losses.append(sum(ls) / len(ls))
            ps = per_min_p95.get(m, ())
            if ps:
                m_p95s.append(statistics.median(ps))
        if len(m_losses) < WORST_HOUR_MIN_VALID_MINS:
            continue
        avg_loss = round(sum(m_losses) / len(m_losses), 2)
        p95_med = round(statistics.median(m_p95s), 1) if m_p95s else 0.0
        key = (avg_loss, p95_med)
        if best_key is None or key > best_key:
            best_key = key
            best_win = {
                "start_sec": w0,
                "end_sec": w1,
                "window_hms": f"{session_sec_to_hms(w0)[:5]}–{session_sec_to_hms(w1)[:5]}",
                "loss_pct": avg_loss,
                "p95_ms": p95_med if m_p95s else None,
                "valid_mins": len(m_losses),
                "worst_target_id": worst_ep[1] if worst_ep else None,
                "worst_target_loss_pct": worst_ep[2]["loss_pct"] if worst_ep else None,
                "worst_target_window_hms": worst_ep[2]["window_hms"] if worst_ep else None,
                "worst_target_p95_ms": worst_ep[2].get("p95_ms") if worst_ep else None,
            }
    return best_win


def compute_corridor_summary(targets_report: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build per-corridor summary ranked by worst member (never averaging away an intra-city/endpoint collapse)."""
    by_corr: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for tr in targets_report.values():
        if tr.get("layer") != "eu_final":
            continue
        corr = tr.get("corridor") or "other"
        by_corr[str(corr)].append(tr)

    known_meta = {c: (code, ar) for c, code, ar in CORRIDOR_META}
    ordered_corrs = [c for c, _, _ in CORRIDOR_META if c in by_corr]
    for c in sorted(by_corr):
        if c not in ordered_corrs:
            ordered_corrs.append(c)

    summary: List[Dict[str, Any]] = []
    for corr in ordered_corrs:
        code, label_ar = known_meta.get(corr, (corr.upper()[:4], corr))
        members_raw = by_corr[corr]

        def _rank_member(t: Dict[str, Any]) -> Tuple[float, float, float]:
            wph = t.get("worst_peak_hour") or {}
            w_loss = float(wph.get("loss_pct")) if wph.get("loss_pct") is not None else -1.0
            pk_loss = float(t.get("peak_loss_pct")) if t.get("peak_loss_pct") is not None else float(t.get("loss_pct") or 0.0)
            pk_rtt = float(t.get("peak_med_ms") or t.get("med_ms") or 0.0)
            return (max(w_loss, pk_loss), pk_loss, pk_rtt)

        members_sorted = sorted(members_raw, key=_rank_member, reverse=True)
        worst = members_sorted[0]
        w_wph = worst.get("worst_peak_hour")
        member_rows = []
        for m in members_sorted:
            mw = m.get("worst_peak_hour")
            member_rows.append({
                "id": m["id"],
                "label_ar": m.get("label_ar", m["id"]),
                "peak_loss_pct": m.get("peak_loss_pct"),
                "peak_med_ms": m.get("peak_med_ms"),
                "offpeak_loss_pct": m.get("offpeak_loss_pct"),
                "offpeak_med_ms": m.get("offpeak_med_ms"),
                "loss_pct": m.get("loss_pct"),
                "worst_peak_hour": mw,
            })

        worst_headline_loss = (
            float(w_wph["loss_pct"])
            if (w_wph and w_wph.get("loss_pct") is not None)
            else (
                float(worst["peak_loss_pct"])
                if worst.get("peak_loss_pct") is not None
                else float(worst.get("loss_pct") or 0.0)
            )
        )
        summary.append({
            "corridor": corr,
            "code": code,
            "label_ar": label_ar,
            "member_count": len(member_rows),
            "worst_target_id": worst["id"],
            "worst_headline_loss_pct": round(worst_headline_loss, 2),
            "worst_peak_loss_pct": worst.get("peak_loss_pct"),
            "worst_peak_med_ms": worst.get("peak_med_ms"),
            "worst_hour_loss_pct": w_wph.get("loss_pct") if w_wph else None,
            "worst_hour_window_hms": w_wph.get("window_hms") if w_wph else None,
            "worst_hour_p95_ms": w_wph.get("p95_ms") if w_wph else None,
            "members": member_rows,
        })
    return summary


def analyze_session(
    logs_dir: Path,
    session_date_str: str,
    cfg: Dict[str, Any],
    explicit_csv: Optional[Path] = None,
) -> Dict[str, Any]:
    """Analyze a noon-to-noon evening session (12:00 Day D -> 12:00 Day D+1 in fixed UTC+01:00)."""
    s_date = _parse_date(session_date_str) or date.today()
    next_date_str = (s_date + timedelta(days=1)).strftime("%Y-%m-%d")

    raw_data: Dict[str, Dict[str, Any]] = {}
    source_csvs: List[Path] = []
    source_metas: List[Path] = []

    if explicit_csv is not None:
        source_csvs.append(explicit_csv)
        m_path = explicit_csv.parent / f"meta_{session_date_str}.jsonl"
        if m_path.exists():
            source_metas.append(m_path)
        raw_metas = _read_raw_meta_events(source_metas)
        clock_model = _ClockOffsetModel(raw_metas)
        meta_events = _filter_meta_events_for_session(raw_metas, s_date, clock_model, single_file_mode=True)
        _load_csv_into(explicit_csv, s_date, raw_data, clock_model, single_file_mode=True)
    else:
        for d_s in (session_date_str, next_date_str):
            c_p = logs_dir / f"ping_{d_s}.csv"
            m_p = logs_dir / f"meta_{d_s}.jsonl"
            if c_p.exists():
                source_csvs.append(c_p)
            if m_p.exists():
                source_metas.append(m_p)
        raw_metas = _read_raw_meta_events(source_metas)
        clock_model = _ClockOffsetModel(raw_metas)
        meta_events = _filter_meta_events_for_session(raw_metas, s_date, clock_model, single_file_mode=False)
        for c_p in source_csvs:
            _load_csv_into(c_p, s_date, raw_data, clock_model, single_file_mode=False)

    # Sort chronologically using (sec, mono_s) so overlapping bad-clock sessions keep monotonic order
    for tid, bucket in raw_data.items():
        if len(bucket["sec"]) > 1:
            order = sorted(range(len(bucket["sec"])), key=lambda k: (bucket["sec"][k], bucket["mono"][k]))
            bucket["sec"] = [bucket["sec"][k] for k in order]
            bucket["rtt"] = [bucket["rtt"][k] for k in order]
            bucket["ttl"] = [bucket["ttl"][k] for k in order]
            bucket["sid"] = [bucket["sid"][k] for k in order]
            bucket["mono"] = [bucket["mono"][k] for k in order]

    # Metadata extraction (before transition detection so restart & route-shift boundaries feed into segmentation!)
    session_starts = [e for e in meta_events if e.get("event_type") == "session_start"]
    colo_events = [e for e in meta_events if e.get("event_type") == "cf_trace"]
    colo_shifts = [e for e in colo_events if e.get("colo_changed")]
    ip_changes = [e for e in colo_events if e.get("ip_changed")]
    ttl_shifts = [e for e in meta_events if e.get("event_type") == "ttl_change"]
    sleep_gaps = [e for e in meta_events if e.get("event_type") == "sleep_or_clock_gap"]
    route_snapshots = [e for e in meta_events if e.get("event_type") == "route_snapshot"]

    restart_secs = sorted({int(e.get("sec", 0)) for e in session_starts[1:]})
    global_route_shift_secs = sorted(
        {int(e.get("sec", 0)) for e in colo_shifts}
        | {int(e.get("sec", 0)) for e in ip_changes}
    )

    utc_offsets_seen = sorted(
        {_safe_int(e.get("utc_offset_s"), 3600) for e in session_starts if e.get("utc_offset_s") is not None}
    )
    non_dz_tz_detected = any(off != 3600 for off in utc_offsets_seen)
    clock_offset_floor_s = int(math.ceil(clock_model.max_abs_offset_s)) if clock_model.max_abs_offset_s > 15.0 else 0

    # Build dirty_local_secs: any second (+/-1s) where home_ont failed OR any target had a TRUE local OS error
    # (Remote router ICMP errors RTT_NET_ERR = -3 NEVER blank other targets!)
    dirty_local_secs: Set[int] = set()
    home_raw = raw_data.get("home_ont")
    if home_raw:
        for s, r in zip(home_raw["sec"], home_raw["rtt"]):
            if r < 0:
                dirty_local_secs.update((s - 1, s, s + 1))
    for tid, bucket in raw_data.items():
        for s, r in zip(bucket["sec"], bucket["rtt"]):
            if r == RTT_LOCAL_ERR:
                dirty_local_secs.update((s - 1, s, s + 1))

    cfg_map = {t["id"]: t for t in cfg.get("targets", [])}
    ordered_ids = [t["id"] for t in cfg.get("targets", []) if t["id"] in raw_data]
    for tid in raw_data:
        if tid not in ordered_ids:
            ordered_ids.append(tid)

    # Shared WAN blackout/outage, host-stall, and corridor-aware dead-target interval detection (wan_events.py)
    corridor_map = get_corridor_map(cfg_map)
    per_target_sec_ok: Dict[str, Dict[int, bool]] = {}
    per_target_mono: Dict[str, Tuple[List[int], List[Optional[float]]]] = {}
    for tid, bucket in raw_data.items():
        smap: Dict[int, bool] = {}
        for s, r in zip(bucket["sec"], bucket["rtt"]):
            if r == RTT_LOCAL_ERR:
                continue
            smap[s] = (r >= 0)
        per_target_sec_ok[tid] = smap
        per_target_mono[tid] = (bucket["sec"], bucket["mono"])

    host_stall_secs = detect_host_stalls(per_target_mono)
    wan_target_ids = [
        tid for tid in ordered_ids
        if cfg_map.get(tid, {}).get("layer", "unknown") != "control"
        and not bool(cfg_map.get(tid, {}).get("is_router_hop", False))
    ]
    eu_final_ids = [
        tid for tid in ordered_ids
        if cfg_map.get(tid, {}).get("layer", "unknown") == "eu_final"
    ]
    home_ont_sec_ok = per_target_sec_ok.get("home_ont")
    all_route_chg_secs = (
        set(global_route_shift_secs)
        | {int(e.get("sec", 0)) for e in ttl_shifts}
    )

    # First-pass WAN detection -> interval dead-target detection -> second-pass WAN excluding dead intervals
    wan_res_init = detect_wan_blackouts(
        per_target_sec_ok=per_target_sec_ok,
        wan_target_ids=wan_target_ids,
        home_ont_sec_ok=home_ont_sec_ok,
        host_stall_secs=host_stall_secs,
        route_or_ip_change_secs=all_route_chg_secs,
    )
    dead_intervals, corridor_outages = detect_dead_target_intervals(
        per_target_sec_ok=per_target_sec_ok,
        eu_target_ids=eu_final_ids,
        corridor_map=corridor_map,
        exclude_secs=dirty_local_secs | wan_res_init["core_reconnect_secs"] | wan_res_init["core_outage_secs"],
    )
    wan_res = (
        detect_wan_blackouts(
            per_target_sec_ok=per_target_sec_ok,
            wan_target_ids=wan_target_ids,
            home_ont_sec_ok=home_ont_sec_ok,
            host_stall_secs=host_stall_secs,
            route_or_ip_change_secs=all_route_chg_secs,
            dead_intervals=dead_intervals,
        )
        if dead_intervals
        else wan_res_init
    )

    # Format human-readable HMS on WAN & corridor events
    for ev in wan_res["events"]:
        ev["start_hms"] = session_sec_to_hms(ev["start_sec"])
        ev["end_hms"] = session_sec_to_hms(ev["end_sec"])
    for co in corridor_outages:
        co["start_hms"] = session_sec_to_hms(co["start_sec"])
        co["end_hms"] = session_sec_to_hms(co["end_sec"])

    wan_seg_split_secs = sorted(
        set(restart_secs)
        | {ev["end_sec"] + 1 for ev in wan_res["events"]}
    )

    targets_report: Dict[str, Dict[str, Any]] = {}
    all_secs: List[int] = []
    evening_secs_seen: Set[int] = set()
    all_outage_gaps: List[Dict[str, Any]] = []
    all_ttl_seg_shifts: List[Dict[str, Any]] = []

    for tid in ordered_ids:
        t_raw = raw_data[tid]
        secs = t_raw["sec"]
        rtts = t_raw["rtt"]
        ttls = t_raw["ttl"]
        sids = t_raw["sid"]
        if secs:
            all_secs.append(secs[0])
            all_secs.append(secs[-1])

        t_cfg = cfg_map.get(tid, {})
        layer = t_cfg.get("layer", "unknown")
        is_router_hop = bool(t_cfg.get("is_router_hop", False))

        t_wan_reconn = set() if layer == "control" else wan_res["per_target_reconnect_secs"].get(tid, set())
        t_wan_outage = set() if layer == "control" else wan_res["per_target_outage_secs"].get(tid, set())
        t_dead_spans = dead_intervals.get(tid, [])
        t_dead_secs: Set[int] = set()
        for d0, d1 in t_dead_spans:
            t_dead_secs.update(range(d0, d1 + 1))

        eff_dirty = set() if layer == "control" else (dirty_local_secs | t_wan_reconn | t_wan_outage | t_dead_secs)

        clean_secs: List[int] = []
        clean_rtts: List[int] = []
        local_err_cnt = 0
        remote_err_cnt = 0
        excluded_local_cnt = 0
        excluded_wan_reconn_cnt = 0
        excluded_wan_outage_cnt = 0
        excluded_dead_cnt = 0

        for s, r in zip(secs, rtts):
            if r == RTT_LOCAL_ERR:
                local_err_cnt += 1
                continue
            # Count evening coverage on non-local-error seconds only
            if EVENING_COV_START_S <= s < EVENING_COV_END_S:
                evening_secs_seen.add(s)
            if r == RTT_NET_ERR:
                remote_err_cnt += 1
            if layer != "control":
                if s in dirty_local_secs:
                    excluded_local_cnt += 1
                    continue
                if s in t_wan_reconn:
                    excluded_wan_reconn_cnt += 1
                    continue
                if s in t_wan_outage:
                    excluded_wan_outage_cnt += 1
                    continue
                if s in t_dead_secs:
                    excluded_dead_cnt += 1
                    continue
            clean_secs.append(s)
            clean_rtts.append(r)

        excluded_cnt = excluded_local_cnt
        sent_clean = len(clean_rtts)
        ok_ms = sorted(v / 10.0 for v in clean_rtts if v >= 0)
        timeouts = sum(1 for v in clean_rtts if v == RTT_TIMEOUT)
        net_errs_clean = sum(1 for v in clean_rtts if v == RTT_NET_ERR)
        total_drops = timeouts + net_errs_clean
        loss_pct = round((total_drops / sent_clean * 100.0), 3) if sent_clean else 0.0

        target_ttl_event_secs = sorted(
            {
                int(e.get("sec", 0))
                for e in ttl_shifts
                if LEGACY_TARGET_MAP.get(str(e.get("target_id", "")), str(e.get("target_id", ""))) == tid
            }
        )
        segments, seg_boundaries = _detect_target_segments(
            secs, rtts, ttls, sids, eff_dirty, wan_seg_split_secs, target_ttl_event_secs
        )
        for b in seg_boundaries:
            if b.get("reason") == "gap" and b.get("gap_s", 0) >= 60:
                all_outage_gaps.append({"target_id": tid, **b})
            elif b.get("reason") == "ttl_shift":
                all_ttl_seg_shifts.append({"target_id": tid, **b})

        route_shift_secs = sorted(
            set(global_route_shift_secs)
            | set(target_ttl_event_secs)
            | {int(b["sec"]) for b in seg_boundaries if b.get("reason") == "ttl_shift"}
        )

        baseline = estimate_baseline(secs, rtts, eff_dirty)
        buckets = compute_minute_buckets(secs, rtts, eff_dirty, segments=segments)

        transitions = (
            {
                "degraded_minutes": 0,
                "windows": [],
                "primary_entry": None,
                "primary_exit": None,
                "entry_status": "NONE",
                "exit_status": "NONE",
            }
            if layer == "control"
            else detect_target_transitions(
                secs,
                rtts,
                eff_dirty,
                buckets,
                baseline,
                segments=segments,
                clock_offset_floor_s=clock_offset_floor_s,
                route_shift_secs=route_shift_secs,
            )
        )

        # Peak (19:00-23:00) vs Off-peak (<18:00 or >=23:30) — compute BOTH median & avg
        peak_r = [r for s, r in zip(clean_secs, clean_rtts) if PEAK_START_S <= s < PEAK_END_S]
        peak_ok = [r / 10.0 for r in peak_r if r >= 0]
        peak_drops = sum(1 for r in peak_r if r in (RTT_TIMEOUT, RTT_NET_ERR))
        peak_loss = round(peak_drops / len(peak_r) * 100.0, 2) if peak_r else None
        peak_avg = round(sum(peak_ok) / len(peak_ok), 1) if peak_ok else None
        peak_med = round(statistics.median(peak_ok), 1) if peak_ok else None

        # Off-peak: prefer unified 02:00-17:59 (s < 18:00 or s >= 02:00 D+1); fallback to 23:30+ on short evening sessions
        off_r_strict = [r for s, r in zip(clean_secs, clean_rtts) if s < 6 * 3600 or s >= WORST_HOUR_END_S]
        off_r = off_r_strict if len(off_r_strict) >= 120 else [
            r for s, r in zip(clean_secs, clean_rtts) if s < 6 * 3600 or s >= EVENING_COV_END_S
        ]
        off_ok = [r / 10.0 for r in off_r if r >= 0]
        off_drops = sum(1 for r in off_r if r in (RTT_TIMEOUT, RTT_NET_ERR))
        off_loss = round(off_drops / len(off_r) * 100.0, 2) if off_r else None
        off_avg = round(sum(off_ok) / len(off_ok), 1) if off_ok else None
        off_med = round(statistics.median(off_ok), 1) if off_ok else None

        worst_peak_hour = (
            None
            if layer == "control"
            else compute_sliding_worst_hour(clean_secs, clean_rtts)
        )

        # Mask public/PPPoE home_ont IP in target display if non-RFC1918
        disp_ip = t_raw["ip"] or t_cfg.get("ip", "")
        if tid == "home_ont" and disp_ip and is_public_ipv4(disp_ip):
            disp_ip = mask_ipv4(disp_ip, keep_octets=2)

        targets_report[tid] = {
            "id": tid,
            "label": t_cfg.get("label", tid),
            "label_ar": t_cfg.get("label_ar", tid),
            "ip": disp_ip,
            "layer": layer,
            "corridor": corridor_map.get(tid),
            "is_router_hop": is_router_hop,
            "color": t_cfg.get("color", "#38bdf8"),
            "sent": sent_clean,
            "lost": total_drops,
            "timeouts": timeouts,
            "remote_errors": remote_err_cnt,
            "local_errors": local_err_cnt,
            "excluded_local_samples": excluded_cnt,
            "excluded_wan_reconnect_samples": excluded_wan_reconn_cnt,
            "excluded_wan_outage_samples": excluded_wan_outage_cnt,
            "excluded_dead_samples": excluded_dead_cnt,
            "dead_intervals": [
                {"start_hms": session_sec_to_hms(d0), "end_hms": session_sec_to_hms(d1), "duration_s": d1 - d0 + 1}
                for d0, d1 in t_dead_spans
            ],
            "loss_pct": loss_pct,
            "baseline_ms": baseline,
            "avg_ms": round(sum(ok_ms) / len(ok_ms), 1) if ok_ms else None,
            "med_ms": round(statistics.median(ok_ms), 1) if ok_ms else None,
            "p95_ms": round(percentile(ok_ms, 95.0), 1) if ok_ms else None,
            "max_ms": round(ok_ms[-1], 1) if ok_ms else None,
            "peak_avg_ms": peak_avg,
            "peak_med_ms": peak_med,
            "peak_loss_pct": peak_loss,
            "offpeak_avg_ms": off_avg,
            "offpeak_med_ms": off_med,
            "offpeak_loss_pct": off_loss,
            "worst_peak_hour": worst_peak_hour,
            "segment_count": len(segments),
            "segment_boundaries": seg_boundaries,
            "buckets": buckets,
            "transitions": transitions,
            "sec": secs,
            "rtt": rtts,
        }

    eu_worst_peak_hour = compute_aggregate_eu_worst_hour(targets_report)
    corridor_summary = compute_corridor_summary(targets_report)

    # Strictly end-to-end targets ONLY (exclude control AND CoPP-prone router hops!)
    e2e_entries = [
        (tid, tr["transitions"]["primary_entry"])
        for tid, tr in targets_report.items()
        if tr["layer"] != "control" and (not tr["is_router_hop"]) and tr["transitions"]["primary_entry"] is not None
    ]
    e2e_exits = [
        (tid, tr["transitions"]["primary_exit"])
        for tid, tr in targets_report.items()
        if tr["layer"] != "control" and (not tr["is_router_hop"]) and tr["transitions"]["primary_exit"] is not None
    ]
    eu_final_exits = [
        (tid, tr["transitions"]["primary_exit"])
        for tid, tr in targets_report.items()
        if tr["layer"] == "eu_final" and tr["transitions"]["primary_exit"] is not None
    ]
    exit_timeline = sorted(
        [
            {
                "target_id": tid,
                "label_ar": tr["label_ar"],
                "layer": tr["layer"],
                "is_router_hop": tr["is_router_hop"],
                "est_sec": tr["transitions"]["primary_exit"]["est_sec"],
                "est_hms": tr["transitions"]["primary_exit"]["est_hms"],
                "win_lo_hms": tr["transitions"]["primary_exit"]["win_lo_hms"],
                "win_hi_hms": tr["transitions"]["primary_exit"]["win_hi_hms"],
                "model_shape": tr["transitions"]["primary_exit"]["model_shape"],
            }
            for tid, tr in targets_report.items()
            if tr["layer"] != "control" and tr["transitions"]["primary_exit"] is not None
        ],
        key=lambda x: x["est_sec"],
    )

    entry_secs = [e["est_sec"] for _, e in e2e_entries]
    exit_secs = [e["est_sec"] for _, e in e2e_exits]
    eu_exit_secs = [e["est_sec"] for _, e in eu_final_exits]
    entry_spread_s = (max(entry_secs) - min(entry_secs)) if len(entry_secs) >= 2 else None
    exit_spread_s = (max(exit_secs) - min(exit_secs)) if len(exit_secs) >= 2 else None
    eu_exit_spread_s = (max(eu_exit_secs) - min(eu_exit_secs)) if len(eu_exit_secs) >= 2 else None

    colos_seen = sorted({str(e.get("colo", "?")) for e in colo_events if e.get("colo")})
    masked_subnets = sorted(
        {mask_ipv4(str(e.get("ip", "")), keep_octets=2) for e in colo_events if e.get("ip")}
    )
    vpn_or_warp_detected = any(bool(e.get("vpn_or_warp_detected", False)) for e in colo_events)
    hop2_ips = sorted(
        {
            mask_ipv4(str(e.get("hop2_ip") or e.get("bng_ip")), keep_octets=2)
            for e in route_snapshots
            if (e.get("hop2_ip") or e.get("bng_ip"))
        }
    )
    detected_transits = sorted(
        {_normalize_carrier(str(c)) for e in route_snapshots for c in (e.get("detected_transits") or []) if c}
    )

    # Detect REAL mid-session route shifts per normalized destination across ALL snapshots.
    # Require persistence (>=2 consecutive snapshots) or corroboration by hop-count / TTL shift
    # so a single-snapshot unanswered hop under peak packet loss never triggers a false route change.
    ttl_shift_secs_by_tid: Dict[str, List[int]] = defaultdict(list)
    for e in ttl_shifts:
        tid_t = LEGACY_TARGET_MAP.get(str(e.get("target_id", "")), str(e.get("target_id", "")))
        if tid_t:
            ttl_shift_secs_by_tid[tid_t].append(_safe_int(e.get("sec"), 0))
    for b in all_ttl_seg_shifts:
        tid_t = LEGACY_TARGET_MAP.get(str(b.get("target_id", "")), str(b.get("target_id", "")))
        if tid_t:
            ttl_shift_secs_by_tid[tid_t].append(_safe_int(b.get("sec"), 0))

    snaps_by_tid: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for snap in route_snapshots:
        cur_traces = snap.get("traces") if isinstance(snap.get("traces"), dict) else {}
        snap_sec = _safe_int(snap.get("sec"), 0)
        for raw_tid, cur_hops in cur_traces.items():
            if not isinstance(cur_hops, list):
                continue
            tid_r = LEGACY_TARGET_MAP.get(str(raw_tid), str(raw_tid))
            cur_carriers = sorted(
                {_normalize_carrier(str(h.get("carrier"))) for h in cur_hops if isinstance(h, dict) and h.get("carrier")}
            )
            ok_hops = [_safe_int(h.get("hop"), 0) for h in cur_hops if isinstance(h, dict) and h.get("status") == "OK" and _safe_int(h.get("hop"), 0) > 0]
            ok_hop = ok_hops[-1] if ok_hops else None
            snaps_by_tid[tid_r].append(
                {
                    "sec": snap_sec,
                    "carriers": cur_carriers,
                    "ok_hop": ok_hop,
                }
            )

    route_changes_detected: List[Dict[str, Any]] = []
    for tid_r, seq in snaps_by_tid.items():
        if len(seq) < 2:
            continue
        tid_ttl_secs = ttl_shift_secs_by_tid.get(tid_r, [])
        base_carriers = seq[0]["carriers"]
        base_ok_hop = seq[0]["ok_hop"]
        i = 1
        while i < len(seq):
            cur = seq[i]
            cur_c = cur["carriers"]
            cur_hop = cur["ok_hop"]
            cur_sec = cur["sec"]

            carriers_diff = (cur_c != base_carriers) and bool(base_carriers or cur_c)
            hop_changed = (
                base_ok_hop is not None
                and cur_hop is not None
                and cur_hop != base_ok_hop
            )
            near_ttl_shift = any(abs(cur_sec - ts) <= 600 for ts in tid_ttl_secs)

            if not carriers_diff and not hop_changed:
                if base_ok_hop is None and cur_hop is not None:
                    base_ok_hop = cur_hop
                i += 1
                continue

            # Check whether this new state persists into the next snapshot (if one exists)
            has_next = (i + 1) < len(seq)
            if has_next:
                nxt = seq[i + 1]
                persists_carriers = (nxt["carriers"] == cur_c)
                persists_hop = (cur_hop is not None and nxt["ok_hop"] == cur_hop)
                reverts_to_base = (nxt["carriers"] == base_carriers) and (
                    base_ok_hop is None or nxt["ok_hop"] in (None, base_ok_hop)
                )
            else:
                persists_carriers = False
                persists_hop = False
                reverts_to_base = False

            added_carriers = set(cur_c) - set(base_carriers)
            is_carrier_dropout_only = carriers_diff and (not added_carriers)
            corroborated = hop_changed or near_ttl_shift

            confirmed = False
            if reverts_to_base:
                # Single-snapshot transient flap or loss dropout (e.g. DE-CIX hop missed once under 20% loss)
                confirmed = False
            elif is_carrier_dropout_only:
                # Missing carrier label alone can just be ICMP timeout on an intermediate hop;
                # require hop-count or TTL corroboration AND persistence (if a next snapshot exists).
                confirmed = corroborated and (persists_carriers or persists_hop or not has_next)
            elif added_carriers:
                # A genuinely new carrier appeared: accept if persistent across 2+ snapshots OR corroborated by hop/TTL.
                confirmed = persists_carriers or corroborated
            elif hop_changed:
                # Same carriers (or both empty) but destination hop count changed: require persistence or TTL shift.
                confirmed = persists_hop or near_ttl_shift

            if confirmed:
                route_changes_detected.append(
                    {
                        "target_id": tid_r,
                        "sec": cur_sec,
                        "hms": session_sec_to_hms(cur_sec),
                        "from_carriers": base_carriers,
                        "to_carriers": cur_c,
                        "from_hops": base_ok_hop,
                        "to_hops": cur_hop,
                    }
                )
                base_carriers = cur_c
                if cur_hop is not None:
                    base_ok_hop = cur_hop
            i += 1
    route_changes_detected.sort(key=lambda r: (r.get("sec", 0), r["target_id"]))

    participant: Dict[str, str] = {
        "wilaya": "Unspecified",
        "speed_tier": "Unspecified",
        "ftth_plan": "Unspecified",
        "connection_type": "Unspecified",
    }
    for ev in reversed(meta_events):
        if ev.get("event_type") == "session_start" and isinstance(ev.get("participant"), dict):
            p = ev["participant"]
            participant = {
                "wilaya": str(p.get("wilaya", "Unspecified")),
                "speed_tier": str(p.get("speed_tier", "Unspecified")),
                "ftth_plan": str(p.get("ftth_plan", "Unspecified")),
                "connection_type": str(p.get("connection_type", "Unspecified")),
            }
            break
    else:
        p_file = _ROOT_DIR / "participant.json"
        if p_file.exists():
            try:
                p = json.loads(p_file.read_text(encoding="utf-8-sig"))
                if isinstance(p, dict):
                    participant = {
                        "wilaya": str(p.get("wilaya", "Unspecified")),
                        "speed_tier": str(p.get("speed_tier", "Unspecified")),
                        "ftth_plan": str(p.get("ftth_plan", "Unspecified")),
                        "connection_type": str(p.get("connection_type", "Unspecified")),
                    }
            except (OSError, json.JSONDecodeError):
                pass

    evening_total_s = EVENING_COV_END_S - EVENING_COV_START_S  # 18,000s (5 hours)
    evening_coverage_pct = round(len(evening_secs_seen) / evening_total_s * 100.0, 1)

    home = targets_report.get("home_ont")
    has_lan_control = (home is not None) and (home["sent"] > 0)
    home_clean = has_lan_control and (home["loss_pct"] < 1.0)

    # Deduplicate outage gaps across targets within 120s into session-level outage events
    session_outage_gaps: List[Dict[str, Any]] = []
    for g in sorted(all_outage_gaps, key=lambda x: x["sec"]):
        if not session_outage_gaps or abs(g["sec"] - session_outage_gaps[-1]["sec"]) > 120:
            session_outage_gaps.append({"sec": g["sec"], "hms": g["hms"], "gap_s": g["gap_s"]})
        else:
            session_outage_gaps[-1]["gap_s"] = max(session_outage_gaps[-1]["gap_s"], g["gap_s"])

    major_outage = any(g["gap_s"] >= 300 for g in session_outage_gaps) or bool(wan_res["outage_events"])
    restart_count = max(0, len(session_starts) - 1)
    has_route_change = bool(route_changes_detected or all_ttl_seg_shifts or colo_shifts or ip_changes)
    clock_drift_warn = clock_model.max_abs_offset_s > 15.0

    quality = {
        "restart_count": restart_count,
        "outage_gaps": session_outage_gaps,
        "major_outage": major_outage,
        "wan_reconnect_events": wan_res["reconnect_events"],
        "wan_outage_events": wan_res["outage_events"],
        "excluded_wan_reconnect_secs": len(wan_res["core_reconnect_secs"]),
        "wan_outage_secs": len(wan_res["core_outage_secs"]),
        "host_stall_events": wan_res["host_stall_events"],
        "corridor_outages": corridor_outages,
        "intl_outage_events": wan_res["intl_outage_events"],
        "sleep_gap_count": len(sleep_gaps),
        "ttl_shift_count": len(ttl_shifts) + len(all_ttl_seg_shifts),
        "route_changes": route_changes_detected,
        "ip_change_count": len(ip_changes),
        "colo_shift_count": len(colo_shifts),
        "max_abs_clock_offset_s": round(clock_model.max_abs_offset_s, 1),
        "clock_corrected": clock_model.applied,
        "clock_drift_warn": clock_drift_warn,
        "non_dz_tz_detected": non_dz_tz_detected,
        "utc_offsets_seen": utc_offsets_seen,
        "has_lan_control": has_lan_control,
        "total_remote_icmp_errors": sum(tr["remote_errors"] for tr in targets_report.values()),
        "total_local_os_errors": sum(tr["local_errors"] for tr in targets_report.values()),
    }

    # Strictly neutral descriptive status — honest about LAN control, coverage, outages, and route shifts
    if not has_lan_control:
        status_code = "NO_LAN_CONTROL"
        status_ar = (
            "لا يوجد مرجع منزلي صالح (home_ont) — لا يمكن استبعاد الأعطال المنزلية تلقائيا في هذه الجلسة؛ "
            "يرجى التأكد من اكتشاف بوابة الراوتر قبل الاعتماد على النتائج."
        )
    elif not home_clean:
        status_code = "HOME_CONTROL_ALERT"
        status_ar = "تنبيه في المرجع المنزلي — سجل المودم المنزلي فقدانا ملحوظا، يرجى فحص الكابل أو الشبكة اللاسلكية قبل الاعتماد على هذه الجلسة."
    elif evening_coverage_pct < 80.0:
        status_code = "INCOMPLETE_EVENING_WINDOW"
        status_ar = (
            f"تغطية مسائية جزئية ({evening_coverage_pct:.1f}% من نافذة 18:30 إلى 23:30 بتوقيت الجزائر) — "
            "اترك المراقبة مستمرة حتى ما بعد الحادية عشرة والنصف ليلا للحصول على مقارنة كاملة."
        )
    elif major_outage or has_route_change or clock_drift_warn:
        status_code = "DESCRIPTIVE_WITH_CAVEATS"
        caveat_parts: List[str] = []
        if major_outage:
            caveat_parts.append("انقطاع مؤقت في التسجيل")
        if has_route_change:
            caveat_parts.append("تغيّر في المسار أثناء الجلسة")
        if clock_drift_warn:
            caveat_parts.append(f"انحراف ساعة الجهاز ({clock_model.max_abs_offset_s:.0f}s)")
        status_ar = (
            "ملخص وصفي مع ملاحظات جودة بيانات (" + "، ".join(caveat_parts) + ") — "
            "تم تقسيم التحليل عند الفواصل وتغيّرات المسار؛ راجع صندوق جودة البيانات في قسم المختصين."
        )
    else:
        status_code = "DESCRIPTIVE_COMPLETE"
        status_ar = (
            "ملخص وصفي محايد للجلسة المسائية بتوقيت الجزائر الثابت (UTC+01:00) — "
            "راجع نطاقات التحول التقريبية ونوع المنحنى (قفزة مقابل تدرّج) وقارن عدة ليال متتالية."
        )

    return {
        "session_date": session_date_str,
        "source_csvs": source_csvs,
        "source_metas": source_metas,
        "participant": participant,
        "masked_subnets": masked_subnets,
        "hop2_ips": hop2_ips,
        "detected_transits": detected_transits,
        "route_snapshots": route_snapshots,
        "latest_route_snapshot": route_snapshots[-1] if route_snapshots else None,
        "route_changes_detected": route_changes_detected,
        "vpn_or_warp_detected": vpn_or_warp_detected,
        "sleep_gaps": sleep_gaps,
        "excluded_local_secs": len(dirty_local_secs),
        "excluded_wan_reconnect_secs": len(wan_res["core_reconnect_secs"]),
        "wan_outage_secs": len(wan_res["core_outage_secs"]),
        "eu_worst_peak_hour": eu_worst_peak_hour,
        "corridor_summary": corridor_summary,
        "corridor_outages": corridor_outages,
        "evening_coverage_pct": evening_coverage_pct,
        "start_sec": min(all_secs) if all_secs else 0,
        "end_sec": max(all_secs) if all_secs else 0,
        "ordered_ids": ordered_ids,
        "targets": targets_report,
        "colos_seen": colos_seen,
        "colo_events": colo_events,
        "colo_shifts": colo_shifts,
        "ttl_shifts": ttl_shifts,
        "quality": quality,
        "exit_timeline": exit_timeline,
        "sync": {
            "e2e_entry_count": len(e2e_entries),
            "e2e_exit_count": len(e2e_exits),
            "e2e_entry_spread_s": entry_spread_s,
            "e2e_exit_spread_s": exit_spread_s,
            "eu_final_exit_spread_s": eu_exit_spread_s,
            "home_clean": home_clean,
            "has_lan_control": has_lan_control,
            "status_code": status_code,
            "status_ar": status_ar,
        },
    }


def collect_multiday_summary(
    logs_dir: Path,
    cfg: Dict[str, Any],
    cached_report: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Summarize evening sessions without re-parsing the already-analyzed active session."""
    rows: List[Dict[str, Any]] = []
    for s_date in discover_sessions(logs_dir):
        if cached_report is not None and cached_report["session_date"] == s_date:
            rep = cached_report
        else:
            rep = analyze_session(logs_dir, s_date, cfg)

        exits = [
            tr["transitions"]["primary_exit"]["est_sec"]
            for tr in rep["targets"].values()
            if tr["layer"] != "control" and (not tr["is_router_hop"]) and tr["transitions"]["primary_exit"] is not None
        ]
        entries = [
            tr["transitions"]["primary_entry"]["est_sec"]
            for tr in rep["targets"].values()
            if tr["layer"] != "control" and (not tr["is_router_hop"]) and tr["transitions"]["primary_entry"] is not None
        ]
        median_entry = session_sec_to_hms(int(statistics.median(entries))) if entries else "--"
        median_exit = session_sec_to_hms(int(statistics.median(exits))) if exits else "--"

        rows.append(
            {
                "session_date": s_date,
                "span": f"{session_sec_to_hms(rep['start_sec'])} - {session_sec_to_hms(rep['end_sec'])}",
                "coverage": f"{rep['evening_coverage_pct']:.0f}%",
                "colos": ", ".join(rep["colos_seen"]) if rep["colos_seen"] else "--",
                "median_entry": median_entry,
                "median_exit": median_exit,
                "exit_spread_s": rep["sync"]["e2e_exit_spread_s"],
                "status_code": rep["sync"]["status_code"],
            }
        )
    return rows


def build_html_report(report: Dict[str, Any], multiday: List[Dict[str, Any]]) -> str:
    """Generate an XSS-safe, offline two-layer dark-mode Arabic/RTL interactive HTML timeline report."""
    js_payload = {
        "session_date": report["session_date"],
        "start_sec": report["start_sec"],
        "end_sec": report["end_sec"],
        "ordered_ids": report["ordered_ids"],
        "colo_shifts": [
            {
                "sec": _safe_int(e.get("sec"), 0),
                "hms": session_sec_to_hms(_safe_int(e.get("sec"), 0)),
                "prev": str(e.get("prev_colo", "?")),
                "curr": str(e.get("colo", "?")),
            }
            for e in report["colo_shifts"]
        ],
        "sleep_gaps": [
            {
                "sec": _safe_int(e.get("sec"), 0),
                "hms": session_sec_to_hms(_safe_int(e.get("sec"), 0)),
                "wall_delta_s": _safe_float(e.get("wall_delta_s"), 0.0),
            }
            for e in report["sleep_gaps"]
        ],
        "targets": {},
    }

    for tid in report["ordered_ids"]:
        tr = report["targets"][tid]
        js_payload["targets"][tid] = {
            "id": str(tr["id"]),
            "label_ar": str(tr["label_ar"]),
            "ip": str(tr["ip"]),
            "layer": str(tr["layer"]),
            "is_router_hop": bool(tr["is_router_hop"]),
            "color": str(tr["color"]) if re.match(r"^#[0-9a-fA-F]{6}$", str(tr["color"])) else "#38bdf8",
            "buckets": tr["buckets"],
            "sec": tr["sec"],
            "rtt": tr["rtt"],
        }

    # Prevent </script> and <!--<script> breakout inside embedded JSON
    payload_json = _json_for_script(js_payload)

    shape_ar_map = {
        "rtt_step": ("قفزة زمن", "badge-step"),
        "rtt_ramp": ("تدرّج زمن", "badge-ramp"),
        "loss_step": ("قفزة فقدان", "badge-step"),
        "loss_ramp": ("تدرّج فقدان", "badge-ramp"),
    }
    status_ar_map = {
        "DESCRIPTIVE_COMPLETE": ("مكتمل — وصفي", "badge-ok"),
        "DESCRIPTIVE_WITH_CAVEATS": ("وصفي مع ملاحظات", "badge-warn"),
        "INCOMPLETE_EVENING_WINDOW": ("تغطية جزئية", "badge-warn"),
        "HOME_CONTROL_ALERT": ("تنبيه المودم المنزلي", "badge-bad"),
        "NO_LAN_CONTROL": ("دون مرجع منزلي", "badge-bad"),
    }

    def _fmt_ms(v: Optional[float]) -> str:
        return f"{v:.1f} ms" if v is not None else "--"

    def _fmt_pct(v: Optional[float]) -> str:
        return f"{v:.2f}%" if v is not None else "--"

    # --- Layer 1: 10-Second Plain-Arabic Observational Cards (NO causal claims; cf_domestic != at_domestic) ---
    home_tr = report["targets"].get("home_ont")
    if not report["sync"].get("has_lan_control", False) or home_tr is None:
        l1_home_badge = '<span class="l1-badge badge-bad">غير متوفر</span>'
        l1_home_body = "لم يتم رصد بوابة المودم المنزلي — لا يمكن استبعاد الأعطال المنزلية تلقائيا."
        l1_home_stat = "home_ont: 0 samples"
    elif home_tr["loss_pct"] < 1.0:
        l1_home_badge = '<span class="l1-badge badge-ok">سليم</span>'
        l1_home_body = "الاتصال بين جهازك والمودم المنزلي مستقر تماما طوال الجلسة (الحد المعتمد: فقدان أقل من 1%)."
        l1_home_stat = f"{_fmt_ms(home_tr['med_ms'])} &bull; {_fmt_pct(home_tr['loss_pct'])} loss"
    else:
        l1_home_badge = '<span class="l1-badge badge-bad">فقدان منزلي</span>'
        l1_home_body = "لوحظ فقدان حزم بين جهازك والمودم المنزلي (تجاوز 1%) — تحقق من الكابل أو Wi-Fi."
        l1_home_stat = f"{_fmt_ms(home_tr['med_ms'])} &bull; {_fmt_pct(home_tr['loss_pct'])} loss"

    # Domestic card: ALWAYS keep cf_domestic and at_domestic as TWO separate explicit rows!
    cf_tr = report["targets"].get("cf_domestic")
    at_tr = report["targets"].get("at_domestic")
    dom_rows: List[str] = []
    for label_dom, d_tr in (("كلودفلير المحلي (1.1.1.1)", cf_tr), ("موقع اتصالات الجزائر (www.at.dz — ثانوي متذبذب)", at_tr)):
        if d_tr is None:
            continue
        pk_l = d_tr.get("peak_loss_pct")
        op_l = d_tr.get("offpeak_loss_pct")
        pk_m = d_tr.get("peak_med_ms")
        op_m = d_tr.get("offpeak_med_ms")
        row_cls = "ok" if (pk_l is not None and pk_l < 1.0) else ("warn" if (pk_l is not None and pk_l < 4.0) else "bad")
        dom_rows.append(
            f'<div class="l1-split-row">'
            f'<span>{html_lib.escape(label_dom)}</span>'
            f'<span dir="ltr" class="mono num {row_cls}">Peak {_fmt_ms(pk_m)} / {_fmt_pct(pk_l)} &rarr; Off {_fmt_ms(op_m)} / {_fmt_pct(op_l)}</span>'
            f"</div>"
        )
    if not dom_rows:
        dom_rows.append('<div class="sub">لا توجد عينات محلية مسجلة.</div>')

    # EU Finals card: strictly observational peak vs off-peak range + chronological exit summary
    eu_finals = [report["targets"][tid] for tid in report["ordered_ids"] if report["targets"][tid]["layer"] == "eu_final"]
    if eu_finals:
        pk_losses = [t["peak_loss_pct"] for t in eu_finals if t["peak_loss_pct"] is not None]
        op_losses = [t["offpeak_loss_pct"] for t in eu_finals if t["offpeak_loss_pct"] is not None]
        pk_meds = [t["peak_med_ms"] for t in eu_finals if t["peak_med_ms"] is not None]
        op_meds = [t["offpeak_med_ms"] for t in eu_finals if t["offpeak_med_ms"] is not None]
        max_pk_loss = max(pk_losses) if pk_losses else 0.0
        max_op_loss = max(op_losses) if op_losses else 0.0
        eu_badge_cls = "badge-ok" if max_pk_loss < 1.0 else ("badge-warn" if max_pk_loss < 5.0 else "badge-bad")
        eu_badge_txt = "مستقر" if max_pk_loss < 1.0 else ("ارتفاع ملحوظ في الذروة" if max_pk_loss < 5.0 else "فقدان مرتفع في الذروة")
        l1_eu_badge = f'<span class="l1-badge {eu_badge_cls}">{eu_badge_txt}</span>'
        eu_exits = [x for x in report.get("exit_timeline", []) if x["layer"] == "eu_final"]
        if eu_exits:
            first_x = eu_exits[0]["est_hms"]
            last_x = eu_exits[-1]["est_hms"]
            exit_note = (
                f'تراجع التأخير والفقدان على الخوادم الأوروبية بين <span dir="ltr" class="mono">{html_lib.escape(first_x)}</span> '
                f'و<span dir="ltr" class="mono">{html_lib.escape(last_x)}</span>.'
                if len(eu_exits) >= 2
                else f'تراجع التأخير والفقدان قرب <span dir="ltr" class="mono">{html_lib.escape(first_x)}</span>.'
            )
        else:
            exit_note = "لم يُسجَّل انتقال خروج واضح ومستوفٍ لشروط التغطية على الخوادم الأوروبية."
        worst_eu_tr = max(
            eu_finals,
            key=lambda t: (
                float((t.get("worst_peak_hour") or {}).get("loss_pct") or 0.0),
                float(t.get("peak_loss_pct") or 0.0),
                float(t.get("peak_med_ms") or 0.0),
            ),
        )
        worst_eu_wph = worst_eu_tr.get("worst_peak_hour")
        if worst_eu_wph:
            worst_ep_note = (
                f' الأسوأ: <span dir="ltr" class="mono">{html_lib.escape(str(worst_eu_tr["id"]))}</span> '
                f'(<span dir="ltr" class="mono">{worst_eu_wph["loss_pct"]:.1f}%</span> @ '
                f'<span dir="ltr" class="mono">{html_lib.escape(str(worst_eu_wph["window_hms"]))}</span>).'
            )
        else:
            worst_ep_note = (
                f' الأسوأ: <span dir="ltr" class="mono">{html_lib.escape(str(worst_eu_tr["id"]))}</span> '
                f'(<span dir="ltr" class="mono">{_fmt_pct(worst_eu_tr.get("peak_loss_pct"))}</span>).'
            )
        l1_eu_body = (
            f"سجّلت الخوادم الأوروبية النهائية ({len(eu_finals)} وجهات) فقدانا بين "
            f'<span dir="ltr" class="mono">{min(pk_losses) if pk_losses else 0.0:.1f}%–{max_pk_loss:.1f}%</span> '
            f'في الذروة (<span dir="ltr" class="mono">19:00–23:00</span>) مقابل '
            f'<span dir="ltr" class="mono">{max_op_loss:.2f}%</span> خارج الذروة.{worst_ep_note} {exit_note}'
        )
        l1_eu_stat = (
            f"Peak med {min(pk_meds):.0f}-{max(pk_meds):.0f} ms | Off {min(op_meds):.0f}-{max(op_meds):.0f} ms"
            if (pk_meds and op_meds)
            else "--"
        )
    else:
        l1_eu_badge = '<span class="l1-badge badge-warn">لا توجد عينات</span>'
        l1_eu_body = "لا توجد خوادم أوروبية نهائية مسجلة في هذه الجلسة."
        l1_eu_stat = "--"

    # --- Layer 1: Per-Corridor & Per-Member Breakdown (Worst Member First — Never Hides Single Collapse) ---
    corr_summary = report.get("corridor_summary") or []
    corridor_section_html = ""
    if corr_summary:
        corr_cards: List[str] = []
        for cs in corr_summary:
            wl = float(cs.get("worst_headline_loss_pct") or 0.0)
            c_badge_cls = "badge-ok" if wl < 2.0 else ("badge-warn" if wl < 5.0 else "badge-bad")
            c_badge_txt = f"{wl:.1f}%"
            single_note = ' <span class="sub">(هدف واحد)</span>' if int(cs.get("member_count") or 0) == 1 else ""
            m_lines: List[str] = []
            for mem in cs.get("members", []):
                mw = mem.get("worst_peak_hour")
                ml_pk = mem.get("peak_loss_pct")
                ml_show = float(mw["loss_pct"]) if (mw and mw.get("loss_pct") is not None) else float(ml_pk or 0.0)
                m_cls = "ok" if ml_show < 2.0 else ("warn" if ml_show < 5.0 else "bad")
                w_txt = (
                    f'W60 {mw["loss_pct"]:.1f}% ({html_lib.escape(str(mw["window_hms"]))})'
                    if mw
                    else f'Peak {_fmt_pct(ml_pk)}'
                )
                m_lines.append(
                    f'<div class="corr-mem-row">'
                    f'<span dir="ltr" class="mono">{html_lib.escape(str(mem["id"]))}</span>'
                    f'<span dir="ltr" class="mono num {m_cls}">{w_txt} &bull; Pk {_fmt_pct(ml_pk)} / {_fmt_ms(mem.get("peak_med_ms"))}</span>'
                    f"</div>"
                )
            corr_cards.append(
                f'<div class="corr-card">'
                f'<div class="l1-head">'
                f'<span class="l1-title"><span dir="ltr" class="mono">{html_lib.escape(str(cs["code"]))}</span> {html_lib.escape(str(cs["label_ar"]))}{single_note}</span>'
                f'<span dir="ltr" class="l1-badge {c_badge_cls} mono">max {c_badge_txt}</span>'
                f"</div>"
                f'<div class="sub" style="margin-bottom:6px">الأسوأ: <span dir="ltr" class="mono">{html_lib.escape(str(cs.get("worst_target_id") or "--"))}</span></div>'
                f'<div class="corr-mem-list">{"".join(m_lines)}</div>'
                f"</div>"
            )
        corridor_section_html = f"""
  <div class="crumb-box">
    <div style="font-weight:700;color:#fff;font-size:0.95rem;margin-bottom:4px">تفصيل الممرات الأوروبية حسب أسوأ خادم داخل كل ممر (لا يُخفى تدهور مسار أو وجهة واحدة بالمتوسط)</div>
    <div class="sub" style="margin-bottom:10px">يُعرض كل ممر بأعلى فقدان بين أعضائه مع نتائج كل خادم منفردا (W60 = أسوأ ساعة منزلقة بين 18:00 و02:00، Pk = ذروة 19:00–23:00).</div>
    <div class="corr-grid">{''.join(corr_cards)}</div>
  </div>
"""

    # --- Layer 1: Per-Destination, Time-Aware 4-Step Visual Route Breadcrumb ---
    route_snaps = report.get("route_snapshots") or []
    latest_snap = report.get("latest_route_snapshot")
    crumb_tabs: List[str] = []
    crumb_panels: List[str] = []
    if latest_snap and isinstance(latest_snap.get("traces"), dict):
        hop2_short = html_lib.escape(", ".join(report.get("hop2_ips", [])) or "بوابة اتصالات الجزائر")
        # Order EU destinations before domestic so the default active breadcrumb highlights an international route
        raw_trace_items = [(k, v) for k, v in latest_snap["traces"].items() if isinstance(v, list)]
        raw_trace_items.sort(key=lambda kv: (0 if str(kv[0]).startswith("eu_") else 1, str(kv[0])))
        shifts_by_tid: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for rc in report.get("route_changes_detected", []):
            shifts_by_tid[str(rc["target_id"])].append(rc)
        # Prefer first shifted EU destination as default tab if any shifted, otherwise first item
        default_c_idx = 0
        for idx_check, (chk_tid, _) in enumerate(raw_trace_items):
            norm_chk = LEGACY_TARGET_MAP.get(str(chk_tid), str(chk_tid))
            if shifts_by_tid.get(norm_chk):
                default_c_idx = idx_check
                break

        for c_idx, (c_tid_raw, c_hops) in enumerate(raw_trace_items):
            c_tid = LEGACY_TARGET_MAP.get(str(c_tid_raw), str(c_tid_raw))
            tr_meta = report["targets"].get(c_tid, {})
            c_label = html_lib.escape(str(tr_meta.get("label_ar", c_tid)))
            cur_carriers = sorted(
                {_normalize_carrier(str(h.get("carrier"))) for h in c_hops if isinstance(h, dict) and h.get("carrier")}
            )
            shift_events = shifts_by_tid.get(c_tid, [])
            shift_note_html = ""
            shift_dot = ""
            if shift_events:
                ev0 = shift_events[0]
                sh_time = html_lib.escape(str(ev0["hms"]))
                from_c = html_lib.escape(" + ".join(ev0["from_carriers"]) or "مسار سابق")
                to_c = html_lib.escape(" + ".join(ev0["to_carriers"]) or "مسار بديل")
                fh, th = ev0.get("from_hops"), ev0.get("to_hops")
                if ev0["from_carriers"] == ev0["to_carriers"] and fh is not None and th is not None and fh != th:
                    shift_note_html = (
                        f'<div class="shift-callout">تغيّر طول المسار منتصف الجلسة عند <span dir="ltr" class="mono">{sh_time}</span>: '
                        f'من <span dir="ltr" class="mono">{fh}</span> إلى <span dir="ltr" class="mono">{th}</span> قفزات '
                        f'(<span dir="ltr" class="mono">{to_c}</span>).</div>'
                    )
                else:
                    hop_sfx = (
                        f' (<span dir="ltr" class="mono">{fh} &rarr; {th} hops</span>)'
                        if (fh is not None and th is not None and fh != th)
                        else ""
                    )
                    shift_note_html = (
                        f'<div class="shift-callout">تغيّر المسار منتصف الجلسة عند <span dir="ltr" class="mono">{sh_time}</span>: '
                        f'من <span dir="ltr" class="mono">{from_c}</span> إلى <span dir="ltr" class="mono">{to_c}</span>{hop_sfx}.</div>'
                    )
                shift_dot = ' <span class="shift-dot" title="تغيّر المسار أثناء الجلسة"></span>'
            transit_step_txt = html_lib.escape(" + ".join(cur_carriers)) if cur_carriers else "عبور دولي / محلي"
            active_c = " active" if c_idx == default_c_idx else ""
            cid = f"crumbPanel_{c_idx}"
            crumb_tabs.append(
                f'<button type="button" class="preset-btn{active_c}" onclick="selectCrumbTab(\'{cid}\', this)">'
                f'{c_label}{shift_dot}</button>'
            )
            crumb_panels.append(
                f"""
                <div id="{cid}" class="crumb-panel{active_c}">
                  <div class="breadcrumb-4">
                    <div class="bc-step">
                      <div class="bc-num">1</div>
                      <div class="bc-title">المودم المنزلي</div>
                      <div dir="ltr" class="mono sub">home_ont</div>
                    </div>
                    <div class="bc-arrow">&larr;</div>
                    <div class="bc-step">
                      <div class="bc-num">2</div>
                      <div class="bc-title">بوابة ولايتك</div>
                      <div dir="ltr" class="mono sub">{hop2_short}</div>
                    </div>
                    <div class="bc-arrow">&larr;</div>
                    <div class="bc-step">
                      <div class="bc-num">3</div>
                      <div class="bc-title">شركات العبور المكتشفة</div>
                      <div dir="ltr" class="mono sub">{transit_step_txt}</div>
                    </div>
                    <div class="bc-arrow">&larr;</div>
                    <div class="bc-step">
                      <div class="bc-num">4</div>
                      <div class="bc-title">الوجهة النهائية</div>
                      <div dir="ltr" class="mono sub">{html_lib.escape(str(c_tid))}</div>
                    </div>
                  </div>
                  {shift_note_html}
                </div>
                """
            )

    breadcrumb_section_html = ""
    if crumb_tabs:
        breadcrumb_section_html = f"""
  <div class="crumb-box">
    <div class="sec-head" style="margin-bottom:8px">
      <div style="font-weight:700;color:#fff;font-size:0.95rem">مسار اتصالك بالخطوات حسب الوجهة (يتابع تغيّرات المسار أثناء الجلسة)</div>
      <div class="preset-bar" style="margin:0">{''.join(crumb_tabs)}</div>
    </div>
    {''.join(crumb_panels)}
  </div>
"""

    # --- Chronological Exit Family Summary ---
    exit_tl = report.get("exit_timeline") or []
    exit_tl_html = ""
    if exit_tl:
        fam_pill = {
            "eu_final": ("أوروبا", "badge-step"),
            "domestic_host": ("محلي", "badge-ramp"),
            "domestic_cdn": ("عقدة محلية", "badge-ok"),
            "eu_transit_hop": ("عبور *", "badge-warn"),
        }
        pills_tl: List[str] = []
        for item in exit_tl:
            fam_t, fam_cls = fam_pill.get(item["layer"], (item["layer"], "badge-censor"))
            pills_tl.append(
                f'<div class="exit-item">'
                f'<span dir="ltr" class="mono tr-hms">{html_lib.escape(item["est_hms"])}</span>'
                f'<span>{html_lib.escape(str(item["label_ar"]))}</span>'
                f'<span class="tr-badge {fam_cls}">{html_lib.escape(fam_t)}</span>'
                f'<span dir="ltr" class="mono sub">[{html_lib.escape(item["win_lo_hms"])} &rarr; {html_lib.escape(item["win_hi_hms"])}]</span>'
                f"</div>"
            )
        exit_tl_html = (
            '<div class="exit-family-box">'
            '<div class="sub" style="margin-bottom:6px;color:#cbd5e1;font-weight:700">الترتيب الزمني للخروج حسب عائلة المسار — توقيت الجزائر الثابت <span dir="ltr" class="mono">UTC+01:00</span>:</div>'
            f'<div class="exit-grid">{"".join(pills_tl)}</div></div>'
        )

    # --- Layer 2: Summary Table Rows (Descriptive Transition Windows — NO "95% CI") ---
    summary_rows_html: List[str] = []
    for tid in report["ordered_ids"]:
        tr = report["targets"][tid]
        pe = tr["transitions"].get("primary_entry")
        px = tr["transitions"].get("primary_exit")
        e_stat = tr["transitions"].get("entry_status", "NONE")
        x_stat = tr["transitions"].get("exit_status", "NONE")
        hop_badge = ' <span class="badge-hop">HOP</span>' if tr["is_router_hop"] else ""
        safe_color = tr["color"] if re.match(r"^#[0-9a-fA-F]{6}$", str(tr["color"])) else "#38bdf8"

        def _fmt_tr(d: Optional[Dict[str, Any]], stat: str) -> str:
            if not d:
                if stat == "LEFT_CENSORED":
                    return '<span class="tr-badge badge-censor">بدأ قبل التسجيل</span>'
                if stat == "RIGHT_CENSORED":
                    return '<span class="tr-badge badge-censor">مستمر لنهاية التسجيل</span>'
                return '<span class="muted">--</span>'
            sec_i = _safe_int(d.get("est_sec"), 0)
            w_lo = str(d.get("win_lo_hms") or d.get("ci_lo_hms", "--"))
            w_hi = str(d.get("win_hi_hms") or d.get("ci_hi_hms", "--"))
            raw_shape = str(d.get("model_shape", ""))
            sh_lbl, sh_cls = shape_ar_map.get(raw_shape, (html_lib.escape(raw_shape), "badge-step"))
            ramp_w = d.get("ramp_span_s") or d.get("ramp_width_s")
            ramp_tag = f" ({int(round(ramp_w / 60.0))} د)" if isinstance(ramp_w, (int, float)) and ramp_w >= 180 else ""
            conf_tag = (
                '<div class="tr-confound">تنبيه: تغيّر مسار قريب</div>'
                if d.get("confounded_by_route_shift")
                else ""
            )
            return (
                f'<button type="button" class="jump-link" onclick="zoomAround({sec_i}, 600)">'
                f'<div class="tr-top"><span dir="ltr" class="mono tr-hms">{html_lib.escape(str(d["est_hms"]))}</span>'
                f'<span class="tr-badge {sh_cls}">{sh_lbl}{html_lib.escape(ramp_tag)}</span></div>'
                f'<div class="sub tr-ci">نطاق: <span dir="ltr" class="mono">{html_lib.escape(w_lo)} &rarr; {html_lib.escape(w_hi)}</span></div>'
                f"{conf_tag}</button>"
            )

        loss_cls = "ok" if tr["loss_pct"] == 0 else ("warn" if tr["loss_pct"] < 2.0 else "bad")
        pk_rtt_show = tr["peak_med_ms"] if tr.get("peak_med_ms") is not None else tr["peak_avg_ms"]
        op_rtt_show = tr["offpeak_med_ms"] if tr.get("offpeak_med_ms") is not None else tr["offpeak_avg_ms"]
        wph = tr.get("worst_peak_hour")
        if wph:
            op_l_txt = f" (off {tr['offpeak_loss_pct']:.1f}%)" if tr.get("offpeak_loss_pct") is not None else ""
            wph_cls = "ok" if wph["loss_pct"] < 1.0 else ("warn" if wph["loss_pct"] < 5.0 else "bad")
            wph_html = (
                f'<div dir="ltr" class="mono num {wph_cls}">{wph["loss_pct"]:.1f}%{html_lib.escape(op_l_txt)}</div>'
                f'<div dir="ltr" class="mono sub num">{html_lib.escape(wph["window_hms"])} &bull; P95 {_fmt_ms(wph.get("p95_ms"))}</div>'
            )
        else:
            wph_html = '<span class="muted">--</span>'
        dead_badge = (
            ' <span class="tr-badge badge-warn">هدف متوقف جزئيا</span>'
            if tr.get("dead_intervals")
            else ""
        )
        summary_rows_html.append(
            f"""
            <tr>
              <td>
                <div class="t-name"><span class="dot" style="background:{safe_color}"></span><span>{html_lib.escape(str(tr['label_ar']))}</span>{hop_badge}{dead_badge}</div>
                <div dir="ltr" class="mono sub num">{html_lib.escape(str(tr['id']))} &bull; {html_lib.escape(str(tr['ip']))}</div>
              </td>
              <td dir="ltr" class="mono num">{tr['sent']:,}</td>
              <td dir="ltr" class="mono num">{_fmt_ms(tr['baseline_ms'])}</td>
              <td dir="ltr" class="mono num">{_fmt_ms(pk_rtt_show)} / {_fmt_pct(tr['peak_loss_pct'])}</td>
              <td dir="ltr" class="mono num">{_fmt_ms(op_rtt_show)} / {_fmt_pct(tr['offpeak_loss_pct'])}</td>
              <td>{wph_html}</td>
              <td dir="ltr" class="mono num {loss_cls}">{tr['loss_pct']:.2f}% ({tr['lost']})</td>
              <td class="tr-cell">{_fmt_tr(pe, e_stat)}</td>
              <td class="tr-cell">{_fmt_tr(px, x_stat)}</td>
            </tr>
            """
        )

    # --- Expert Drawer: Data Quality Box + Route Snapshots + Multiday ---
    q = report.get("quality", {})
    outage_desc_html = (
        '<span dir="ltr" class="mono">'
        + html_lib.escape(", ".join(f"{g['hms']} ({int(g['gap_s'])}s)" for g in q.get("outage_gaps", [])))
        + "</span>"
        if q.get("outage_gaps")
        else '<span class="ok">لا توجد انقطاعات</span>'
    )
    wan_rec_evs = q.get("wan_reconnect_events", [])
    wan_out_evs = q.get("wan_outage_events", [])
    corr_out_evs = q.get("corridor_outages", [])
    wan_rec_html = (
        '<span dir="ltr" class="mono">'
        + html_lib.escape(
            ", ".join(
                f"{e['start_hms']} ({int(e['duration_s'])}s, {'IP/route' if e.get('ip_or_route_changed') else 'same-IP'})"
                for e in wan_rec_evs
            )
        )
        + "</span>"
        if wan_rec_evs
        else '<span class="ok">0</span>'
    )
    wan_out_html = (
        '<span dir="ltr" class="mono bad">'
        + html_lib.escape(", ".join(f"{e['start_hms']} ({int(e['duration_s'])}s)" for e in wan_out_evs))
        + "</span>"
        if wan_out_evs
        else '<span class="ok">0</span>'
    )
    corr_out_html = (
        '<span dir="ltr" class="mono bad">'
        + html_lib.escape(", ".join(f"{c['corridor']} @ {c['start_hms']} ({int(c['duration_s'])}s)" for c in corr_out_evs))
        + "</span>"
        if corr_out_evs
        else '<span class="ok">0</span>'
    )
    eu_wph = report.get("eu_worst_peak_hour")
    if eu_wph:
        wt_part = (
            f' &bull; worst: {html_lib.escape(str(eu_wph["worst_target_id"]))} {eu_wph["worst_target_loss_pct"]:.1f}%'
            if eu_wph.get("worst_target_id") and eu_wph.get("worst_target_loss_pct") is not None
            else ""
        )
        eu_wph_html = (
            f'<span dir="ltr" class="mono num">avg {eu_wph["loss_pct"]:.1f}% @ {html_lib.escape(eu_wph["window_hms"])} '
            f'(P95 {_fmt_ms(eu_wph.get("p95_ms"))}){wt_part}</span>'
        )
    else:
        eu_wph_html = '<span class="sub">--</span>'
    route_chg_html = (
        '<div class="dq-shifts">'
        + "".join(
            f'<span dir="ltr" class="pill-transit">{html_lib.escape(rc["target_id"])} @ {html_lib.escape(rc["hms"])}: '
            f'{html_lib.escape("+".join(rc["from_carriers"]) or "?")} &rarr; {html_lib.escape("+".join(rc["to_carriers"]) or "alt")}</span>'
            for rc in q.get("route_changes", [])
        )
        + "</div>"
        if q.get("route_changes")
        else '<span class="sub">لم يُسجَّل تغيّر مزودين بين لقطات التتبع</span>'
    )
    clock_status_lbl = (
        '<span class="tr-badge badge-warn">تم التصحيح القطعي</span>'
        if q.get("clock_corrected")
        else '<span class="tr-badge badge-ok">ضمن الحد الطبيعي</span>'
    )
    tz_val_html = (
        '<span class="tr-badge badge-warn">مُحوَّل تلقائيا</span> <span dir="ltr" class="mono">UTC+01:00</span>'
        if q.get("non_dz_tz_detected")
        else '<span class="sub">توقيت الجزائر الثابت</span> <span dir="ltr" class="mono">UTC+01:00</span>'
    )

    data_quality_html = f"""
    <div class="dq-box">
      <div style="font-weight:700;color:#fff;margin-bottom:8px">صندوق جودة البيانات وسلامة القياس — للمختصين</div>
      <div class="dq-grid">
        <div class="dq-item"><span class="sub">إعادات التشغيل</span><span dir="ltr" class="mono num">{_safe_int(q.get('restart_count'), 0)}</span></div>
        <div class="dq-item"><span class="sub">انقطاعات القياس (أكثر من 60 ثانية)</span>{outage_desc_html}</div>
        <div class="dq-item"><span class="sub">انحراف ساعة الجهاز</span><span class="dq-val"><span dir="ltr" class="mono">max |offset| = {q.get('max_abs_clock_offset_s', 0.0):.1f}s</span> {clock_status_lbl}</span></div>
        <div class="dq-item"><span class="sub">المنطقة الزمنية المرجعية</span><span class="dq-val">{tz_val_html}</span></div>
        <div class="dq-item"><span class="sub">تحولات المسار والعنوان</span><span dir="ltr" class="mono num">TTL={_safe_int(q.get('ttl_shift_count'), 0)} &bull; Colo={_safe_int(q.get('colo_shift_count'), 0)} &bull; IP={_safe_int(q.get('ip_change_count'), 0)}</span></div>
        <div class="dq-item"><span class="sub">أخطاء راوتر بعيدة مقابل محلية</span><span dir="ltr" class="mono num">Remote ICMP={_safe_int(q.get('total_remote_icmp_errors'), 0)} &bull; Local OS={_safe_int(q.get('total_local_os_errors'), 0)} &bull; LAN Excl={report['excluded_local_secs']}s</span></div>
        <div class="dq-item"><span class="sub">انقطاعات WAN قصيرة (حتى 45 ثانية — مستبعدة من الازدحام)</span>{wan_rec_html}</div>
        <div class="dq-item"><span class="sub">انقطاعات WAN طويلة (&gt; 45 ثانية — فقدان توفر)</span>{wan_out_html}</div>
        <div class="dq-item"><span class="sub">انقطاع ممر أوروبي كامل</span>{corr_out_html}</div>
        <div class="dq-item"><span class="sub">أسوأ ساعة ذروة أوروبية (18:00–02:00)</span>{eu_wph_html}</div>
      </div>
      <div style="margin-top:10px;display:flex;flex-wrap:wrap;align-items:center;gap:8px">
        <span class="sub">تغيّرات المسار الموثقة بين لقطات التتبع:</span>
        {route_chg_html}
      </div>
    </div>
"""

    route_section_html = ""
    if latest_snap and isinstance(latest_snap.get("traces"), dict):
        tab_btns: List[str] = []
        tab_panels: List[str] = []
        trace_items = [(k, v) for k, v in latest_snap["traces"].items() if isinstance(v, list)]
        for t_idx, (trace_tid, hops) in enumerate(trace_items):
            valid_hops = [h for h in hops if isinstance(h, dict) and h.get("ip") != "*"]
            if not valid_hops:
                continue
            carriers = sorted({_normalize_carrier(str(h.get("carrier"))) for h in valid_hops if h.get("carrier")})
            last_rtt = valid_hops[-1].get("rtt_ms")
            last_rtt_s = f"{last_rtt:.0f} ms" if isinstance(last_rtt, (int, float)) else "--"
            active_cls = " active" if not tab_btns else ""
            safe_tid = html_lib.escape(str(trace_tid))
            tab_id = f"routePanel_{t_idx}"
            tab_btns.append(
                f'<button type="button" class="route-tab{active_cls}" data-target="{tab_id}" onclick="selectRouteTab(\'{tab_id}\', this)">'
                f'<span dir="ltr" class="mono">{safe_tid}</span>'
                f'<span dir="ltr" class="mono tab-meta">{len(valid_hops)} hops &bull; {html_lib.escape(last_rtt_s)}</span>'
                f"</button>"
            )
            html_prefixes16 = {
                p16
                for ip_s in (report.get("masked_subnets") or []) + (report.get("hop2_ips") or [])
                for p16 in (_ipv4_prefix16(ip_s),)
                if p16
            }
            panel_rows: List[str] = []
            for h in valid_hops:
                hop_n = _safe_int(h.get("hop"), 0)
                rtt_s = f"{h['rtt_ms']:.0f} ms" if isinstance(h.get("rtt_ms"), (int, float)) else "--"
                carrier_raw = _normalize_carrier(str(h.get("carrier") or ""))
                carrier_html = (
                    f'<span dir="ltr" class="pill-transit">{html_lib.escape(carrier_raw)}</span>'
                    if carrier_raw
                    else '<span class="muted">--</span>'
                )
                safe_hop_ip, was_masked = _mask_html_hop_ip(
                    hop_n,
                    str(h.get("ip", "")),
                    participant_prefixes16=html_prefixes16,
                    is_final_ok=(str(h.get("status", "")) == "OK"),
                )
                rdns_raw = "" if was_masked else str(h.get("rdns") or "")
                rdns_html = html_lib.escape(rdns_raw) if rdns_raw else '<span class="muted">--</span>'
                panel_rows.append(
                    f"<tr>"
                    f'<td dir="ltr" class="mono num">{html_lib.escape(str(hop_n))}</td>'
                    f'<td dir="ltr" class="mono num">{html_lib.escape(safe_hop_ip)}</td>'
                    f'<td dir="ltr" class="mono num">{html_lib.escape(rtt_s)}</td>'
                    f'<td dir="ltr" class="mono sub">{rdns_html}</td>'
                    f"<td>{carrier_html}</td>"
                    f"</tr>"
                )
            carriers_html = (
                "".join(f'<span dir="ltr" class="pill-transit">{html_lib.escape(c)}</span>' for c in carriers)
                if carriers
                else '<span class="sub">لم يُكتشف اسم مزود صريح في PTR</span>'
            )
            tab_panels.append(
                f"""
                <div id="{tab_id}" class="route-panel{active_cls}">
                  <div class="route-summary">
                    <span class="sub">المزودون المكتشفون على هذا المسار:</span>
                    <div class="pill-row">{carriers_html}</div>
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>القفزة</th>
                          <th>العنوان</th>
                          <th>الزمن</th>
                          <th>الاسم العكسي للراوتر (PTR / rDNS)</th>
                          <th>المزود المكتشف</th>
                        </tr>
                      </thead>
                      <tbody>
                        {''.join(panel_rows)}
                      </tbody>
                    </table>
                  </div>
                </div>
                """
            )
        if tab_btns:
            snap_ts = html_lib.escape(str(latest_snap.get("timestamp_local", ""))[:19])
            route_section_html = f"""
    <div style="margin-top:16px">
      <div class="sec-head">
        <h3 style="margin:0;font-size:0.98rem;color:#fff">بصمة المسار والاسم العكسي للراوترات (PTR / rDNS)</h3>
        <span dir="ltr" class="mono sub">Latest Snapshot: {snap_ts} ({len(route_snaps)} total)</span>
      </div>
      <div class="route-tabs">{''.join(tab_btns)}</div>
      {''.join(tab_panels)}
    </div>
"""

    multiday_rows_html: List[str] = []
    for row in multiday:
        sp = f"{row['exit_spread_s']}s" if row["exit_spread_s"] is not None else "--"
        st_lbl, st_cls = status_ar_map.get(str(row["status_code"]), (html_lib.escape(str(row["status_code"])), "badge-warn"))
        multiday_rows_html.append(
            f"""
            <tr>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['session_date']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['span']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['coverage']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['colos']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['median_entry']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(str(row['median_exit']))}</td>
              <td dir="ltr" class="mono num">{html_lib.escape(sp)}</td>
              <td><span class="status-pill {st_cls}">{st_lbl}</span></td>
            </tr>
            """
        )

    banner_cls = "banner-amber" if report["sync"]["status_code"] != "DESCRIPTIVE_COMPLETE" else "banner-sky"
    exit_spread_disp = (
        f"{report['sync']['eu_final_exit_spread_s']}s"
        if report["sync"].get("eu_final_exit_spread_s") is not None
        else (f"{report['sync']['e2e_exit_spread_s']}s" if report["sync"]["e2e_exit_spread_s"] is not None else "--")
    )
    entry_spread_disp = (
        f"{report['sync']['e2e_entry_spread_s']}s" if report["sync"]["e2e_entry_spread_s"] is not None else "--"
    )
    colos_disp = html_lib.escape(", ".join(report["colos_seen"]) if report["colos_seen"] else "N/A")
    subnets_disp = html_lib.escape(", ".join(report.get("masked_subnets", [])) if report.get("masked_subnets") else "N/A")
    hop2_disp = html_lib.escape(", ".join(report.get("hop2_ips", [])) if report.get("hop2_ips") else "N/A")
    transits_list = report.get("detected_transits", [])
    transits_pills_html = (
        "".join(f'<span dir="ltr" class="pill-transit">{html_lib.escape(str(x))}</span>' for x in transits_list)
        if transits_list
        else '<span class="muted">--</span>'
    )
    vpn_banner_html = (
        '<div class="banner banner-amber"><strong>تنبيه منهجي:</strong> تم رصد استخدام VPN أو Cloudflare WARP أثناء التسجيل — يجب إيقافهما لقياس مسار اتصالات الجزائر الحقيقي.</div>'
        if report.get("vpn_or_warp_detected")
        else ""
    )
    clock_banner_html = (
        f'<div class="banner banner-amber"><strong>تنبيه توقيت الجهاز:</strong> تم رصد انحراف ساعة الجهاز عن مرجع Cloudflare بمقدار '
        f'<span dir="ltr" class="mono">{q.get("max_abs_clock_offset_s", 0.0):.1f}s</span> — '
        f'{"تم تطبيق تصحيح قطعي عند القراءة دون تعديل السجلات الخام." if q.get("clock_corrected") else "يرجى مزامنة ساعة ويندوز (NTP)."}</div>'
        if q.get("clock_drift_warn") or q.get("non_dz_tz_detected")
        else ""
    )
    part = report.get("participant", {})
    wilaya_disp = html_lib.escape(str(part.get("wilaya", "Unspecified")))
    tier_raw = str(part.get("speed_tier", "Unspecified"))
    plan_raw = str(part.get("ftth_plan", "Unspecified"))
    tier_disp = html_lib.escape(f"{tier_raw} ({plan_raw})" if plan_raw != "Unspecified" else tier_raw)
    conn_disp = html_lib.escape(str(part.get("connection_type", "Unspecified")))
    span_disp = html_lib.escape(f"{session_sec_to_hms(report['start_sec'])} - {session_sec_to_hms(report['end_sec'])}")
    safe_day = html_lib.escape(str(report["session_date"]))
    safe_status_ar = html_lib.escape(str(report["sync"]["status_ar"]))
    meta_json = _json_for_script(
        {
            "day": str(report["session_date"]),
            "wilaya": str(part.get("wilaya", "Unspecified")),
            "colos": ", ".join(report["colos_seen"]) if report["colos_seen"] else "N/A",
        }
    )

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>FTTH DZ Peak Monitor Session — {safe_day}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --card: #111827;
    --elev: #182234;
    --border: #1f2d42;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --sky: #38bdf8;
    --emerald: #34d399;
    --amber: #f59e0b;
    --rose: #fb7185;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", Tahoma, Arial, sans-serif;
    line-height: 1.6;
  }}
  .mono {{
    font-family: Consolas, "Cascadia Mono", "Courier New", monospace;
    unicode-bidi: isolate;
  }}
  .num {{ white-space: nowrap; font-variant-numeric: tabular-nums; }}
  .wrap {{ max-width: 1320px; margin: 0 auto; padding: 24px 18px 52px; }}
  header, section {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 20px 22px;
    margin-bottom: 18px;
  }}
  .sec-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
  }}
  h1 {{
    margin: 0 0 6px;
    font-size: 1.42rem;
    color: #fff;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }}
  .date-pill {{
    font-size: 0.9rem;
    padding: 3px 10px;
    border-radius: 999px;
    background: rgba(56,189,248,0.12);
    border: 1px solid rgba(56,189,248,0.35);
    color: var(--sky);
    font-weight: 700;
  }}
  h2 {{ margin: 0 0 12px; font-size: 1.08rem; color: #fff; }}
  .sec-head h2 {{ margin: 0; }}
  .sub {{ color: var(--muted); font-size: 0.80rem; }}
  .icmp-note {{
    margin-top: 10px;
    padding: 9px 13px;
    border-radius: 10px;
    background: rgba(148,163,184,0.08);
    border: 1px solid rgba(148,163,184,0.22);
    font-size: 0.82rem;
    color: #cbd5e1;
  }}
  .l1-grid {{
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin-top: 14px;
  }}
  @media (max-width: 960px) {{ .l1-grid {{ grid-template-columns: 1fr; }} }}
  .l1-card {{
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 13px;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 8px;
  }}
  .l1-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; }}
  .l1-title {{ font-weight: 700; color: #fff; font-size: 0.96rem; }}
  .l1-badge {{ padding: 2px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; white-space: nowrap; }}
  .l1-body {{ font-size: 0.84rem; color: #cbd5e1; }}
  .l1-split {{ display: flex; flex-direction: column; gap: 6px; }}
  .l1-split-row {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 6px;
    padding: 6px 8px;
    border-radius: 8px;
    background: rgba(17,24,39,0.8);
    border: 1px solid var(--border);
    font-size: 0.78rem;
  }}
  .crumb-box {{
    margin-top: 14px;
    padding: 14px 16px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 13px;
  }}
  .crumb-panel {{ display: none; }}
  .crumb-panel.active {{ display: block; }}
  .breadcrumb-4 {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-top: 8px;
  }}
  .bc-step {{
    flex: 1 1 170px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 9px 11px;
  }}
  .bc-num {{
    display: inline-block;
    width: 20px;
    height: 20px;
    line-height: 20px;
    text-align: center;
    border-radius: 999px;
    background: rgba(56,189,248,0.16);
    color: var(--sky);
    font-size: 0.72rem;
    font-weight: 700;
    margin-bottom: 4px;
  }}
  .bc-title {{ font-size: 0.84rem; font-weight: 700; color: #fff; }}
  .bc-arrow {{ color: var(--sky); font-size: 1.1rem; font-weight: 700; }}
  .shift-callout {{
    margin-top: 9px;
    padding: 7px 11px;
    border-radius: 8px;
    background: rgba(245,158,11,0.10);
    border: 1px solid rgba(245,158,11,0.35);
    color: #fde68a;
    font-size: 0.80rem;
  }}
  .shift-dot {{
    display: inline-block;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--amber);
    margin-right: 4px;
    vertical-align: middle;
  }}
  .dq-val {{ display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; }}
  .dq-shifts {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .exit-family-box {{
    margin-top: 12px;
    padding: 12px 14px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 12px;
  }}
  .corr-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 10px;
  }}
  .corr-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 12px;
  }}
  .corr-mem-list {{ display: flex; flex-direction: column; gap: 4px; }}
  .corr-mem-row {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    font-size: 0.77rem;
    padding: 3px 6px;
    border-radius: 6px;
    background: var(--bg);
  }}
  .exit-grid {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .exit-item {{
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 8px;
    background: var(--card);
    border: 1px solid var(--border);
    font-size: 0.79rem;
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin-top: 14px;
  }}
  @media (max-width: 960px) {{ .kpis {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  @media (max-width: 600px) {{ .kpis {{ grid-template-columns: 1fr; }} }}
  .kpi {{
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 82px;
  }}
  .kpi .k {{ font-size: 0.78rem; color: var(--muted); }}
  .kpi .v {{ font-size: 0.98rem; font-weight: 700; color: var(--sky); margin-top: 6px; text-align: right; }}
  .kpi .hop2-line {{ margin-top: 4px; color: #e2e8f0; font-weight: 700; text-align: right; }}
  .pill-row {{ display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }}
  .pill-transit {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 6px;
    background: rgba(56,189,248,0.10);
    border: 1px solid rgba(56,189,248,0.28);
    color: #bae6fd;
    font-size: 0.72rem;
    font-family: Consolas, monospace;
    white-space: nowrap;
  }}
  .banner {{
    margin-top: 12px;
    padding: 12px 16px;
    border-radius: 12px;
    border: 1px solid var(--border);
    border-right-width: 4px;
    font-size: 0.90rem;
  }}
  .banner-amber {{ background: rgba(245,158,11,0.08); border-color: rgba(245,158,11,0.35); border-right-color: var(--amber); }}
  .banner-sky {{ background: rgba(56,189,248,0.08); border-color: rgba(56,189,248,0.35); border-right-color: var(--sky); }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }}
  .preset-bar {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-bottom: 10px; }}
  button, input[type="text"] {{
    background: var(--elev);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 11px;
    font-size: 0.81rem;
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s;
  }}
  button:hover {{ border-color: var(--sky); color: #fff; }}
  button.btn-accent {{
    background: rgba(56,189,248,0.12);
    border-color: rgba(56,189,248,0.4);
    color: #e0f2fe;
  }}
  button.btn-accent:hover {{ background: rgba(56,189,248,0.22); }}
  button.preset-btn {{ padding: 4px 10px; font-size: 0.76rem; border-radius: 999px; }}
  button.preset-btn.active {{
    background: rgba(56,189,248,0.18);
    border-color: var(--sky);
    color: #fff;
  }}
  input[type="text"] {{ cursor: text; width: 90px; text-align: center; }}
  .chips {{ display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 12px; }}
  .chip {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    background: var(--bg);
    border: 1px solid var(--border);
    font-size: 0.79rem;
    cursor: pointer;
    user-select: none;
    transition: opacity 0.15s, border-color 0.15s;
  }}
  .chip:hover {{ border-color: #334155; }}
  .chip.off {{ opacity: 0.36; }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }}
  .canvas-box {{
    position: relative;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px 12px 10px;
  }}
  .chart-label {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 0.78rem;
    color: var(--muted);
    margin: 2px 4px 6px;
  }}
  .chart-label.loss-lbl {{ margin-top: 10px; padding-top: 8px; border-top: 1px solid #162033; }}
  canvas {{ display: block; width: 100%; cursor: crosshair; }}
  #tooltip {{
    position: absolute;
    pointer-events: none;
    display: none;
    background: rgba(15, 23, 42, 0.96);
    border: 1px solid var(--sky);
    border-radius: 10px;
    padding: 9px 12px;
    font-size: 0.78rem;
    z-index: 20;
    min-width: 225px;
    box-shadow: 0 12px 32px rgba(0,0,0,0.65);
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.83rem; text-align: right; }}
  th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  th {{ background: var(--elev); color: #cbd5e1; font-weight: 700; white-space: nowrap; }}
  tr:hover td {{ background: rgba(24,34,52,0.5); }}
  .t-name {{ display: flex; align-items: center; gap: 7px; font-weight: 600; color: #fff; white-space: nowrap; }}
  .badge-hop {{
    font-size: 0.68rem;
    padding: 1px 5px;
    border-radius: 5px;
    background: rgba(245,158,11,0.18);
    color: var(--amber);
    border: 1px solid rgba(245,158,11,0.35);
    font-family: Consolas, monospace;
  }}
  .ok {{ color: var(--emerald); font-weight: 700; }}
  .warn {{ color: var(--amber); font-weight: 700; }}
  .bad {{ color: var(--rose); font-weight: 700; }}
  .muted {{ color: var(--muted); }}
  .tr-cell {{ white-space: nowrap; }}
  .jump-link {{
    padding: 5px 9px;
    font-size: 0.77rem;
    text-align: right;
    min-width: 176px;
  }}
  .tr-top {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
  .tr-hms {{ font-weight: 700; color: #fff; }}
  .tr-ci {{ margin-top: 2px; font-size: 0.72rem; }}
  .tr-confound {{ margin-top: 3px; font-size: 0.69rem; color: #fcd34d; }}
  .tr-badge {{
    font-size: 0.68rem;
    padding: 1px 6px;
    border-radius: 5px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .badge-step {{ background: rgba(56,189,248,0.16); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.32); }}
  .badge-ramp {{ background: rgba(167,139,250,0.18); color: #c4b5fd; border: 1px solid rgba(167,139,250,0.35); }}
  .badge-censor {{ background: rgba(148,163,184,0.14); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.30); }}
  .status-pill {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 700;
    white-space: nowrap;
  }}
  .badge-ok {{ background: rgba(52,211,153,0.14); color: var(--emerald); border: 1px solid rgba(52,211,153,0.35); }}
  .badge-warn {{ background: rgba(245,158,11,0.14); color: var(--amber); border: 1px solid rgba(245,158,11,0.35); }}
  .badge-bad {{ background: rgba(251,113,133,0.14); color: var(--rose); border: 1px solid rgba(251,113,133,0.35); }}
  details.expert-drawer {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 16px 22px;
    margin-bottom: 18px;
  }}
  details.expert-drawer > summary {{
    cursor: pointer;
    font-weight: 700;
    font-size: 1.02rem;
    color: var(--sky);
    list-style: none;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  details.expert-drawer > summary::-webkit-details-marker {{ display: none; }}
  .dq-box {{
    margin-top: 14px;
    padding: 14px 16px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 12px;
  }}
  .dq-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px 14px;
  }}
  @media (max-width: 780px) {{ .dq-grid {{ grid-template-columns: 1fr; }} }}
  .dq-item {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 0.79rem;
  }}
  .route-tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
  .route-tab {{
    display: inline-flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 2px;
    padding: 7px 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 10px;
  }}
  .route-tab.active {{
    background: rgba(56,189,248,0.12);
    border-color: var(--sky);
    color: #fff;
  }}
  .tab-meta {{ font-size: 0.71rem; color: var(--muted); }}
  .route-panel {{ display: none; }}
  .route-panel.active {{ display: block; }}
  .route-summary {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
    padding: 8px 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 10px;
  }}
  .route-summary .pill-row {{ margin-top: 0; }}
  .sec-table-box {{ max-height: 420px; overflow: auto; margin-top: 12px; border: 1px solid var(--border); border-radius: 10px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>
      <span>تقرير الجلسة المسائية بالثانية</span>
      <span dir="ltr" class="mono date-pill">{safe_day}</span>
    </h1>
    <div class="sub">
      ملخص وصفي محايد بتوقيت الجزائر الثابت (<span dir="ltr" class="mono">UTC+01:00</span>) — استبعاد تلقائي لثواني الأعطال المنزلية وقفزات التوجيه الوسطى.
    </div>

    <div class="icmp-note">
      <strong>تنبيه علمي:</strong> هذا القياس يرصد زمن الاستجابة وفقدان حزم <span dir="ltr" class="mono">ICMP</span> فقط ولا يساوي بالضرورة سرعة التحميل القصوى (<span dir="ltr" class="mono">ICMP &ne; Downloads</span>).
    </div>

    <div class="banner {banner_cls}">
      <strong>حالة الجلسة:</strong> {safe_status_ar}
    </div>
    {vpn_banner_html}
    {clock_banner_html}

    <!-- Layer 1: 10-Second Plain-Arabic Summary -->
    <div class="l1-grid">
      <div class="l1-card">
        <div class="l1-head">
          <span class="l1-title">1. الشبكة المنزلية والمودم</span>
          {l1_home_badge}
        </div>
        <div class="l1-body">{l1_home_body}</div>
        <div dir="ltr" class="mono sub num">{l1_home_stat}</div>
      </div>
      <div class="l1-card">
        <div class="l1-head">
          <span class="l1-title">2. المسارات داخل الجزائر</span>
          <span class="l1-badge badge-step">هدفان منفصلان</span>
        </div>
        <div class="l1-split">{''.join(dom_rows)}</div>
        <div class="sub">يُعرض كل هدف محلي على حدة لأن سلوك العقدة المحلية قد يختلف عن موقع اتصالات الجزائر.</div>
      </div>
      <div class="l1-card">
        <div class="l1-head">
          <span class="l1-title">3. الخوادم الأوروبية النهائية</span>
          {l1_eu_badge}
        </div>
        <div class="l1-body">{l1_eu_body}</div>
        <div dir="ltr" class="mono sub num">{l1_eu_stat}</div>
      </div>
    </div>

    {corridor_section_html}
    {breadcrumb_section_html}
    {exit_tl_html}

    <div class="kpis">
      <div class="kpi">
        <div class="k">المشارك والشبكة</div>
        <div dir="ltr" class="v mono num">{wilaya_disp} &bull; {tier_disp} &bull; {conn_disp}</div>
      </div>
      <div class="kpi">
        <div class="k">النطاق المقنّع وعقدة كلودفلير</div>
        <div dir="ltr" class="v mono num">{subnets_disp} ({colos_disp})</div>
      </div>
      <div class="kpi">
        <div class="k">القفزة الثانية والمزودون المكتشفون</div>
        <div dir="ltr" class="mono sub hop2-line">Hop2: {hop2_disp}</div>
        <div class="pill-row">{transits_pills_html}</div>
      </div>
      <div class="kpi">
        <div class="k">الفترة وتغطية المساء (18:30–23:30)</div>
        <div dir="ltr" class="v mono num">{span_disp} ({report['evening_coverage_pct']:.0f}%)</div>
      </div>
      <div class="kpi">
        <div class="k">تباعد دخول / خروج الأهداف النهائية</div>
        <div dir="ltr" class="v mono num">{entry_spread_disp} / {exit_spread_disp}</div>
      </div>
      <div class="kpi">
        <div class="k">التحولات والفجوات المستبعدة</div>
        <div dir="ltr" class="v mono num">{len(report['colo_shifts'])} colo &bull; {len(report['sleep_gaps'])} gap &bull; {report['excluded_local_secs']}s LAN &bull; {report.get('excluded_wan_reconnect_secs', 0)}s WAN</div>
      </div>
    </div>
  </header>

  <section>
    <div class="sec-head">
      <h2>الرسم التفاعلي بالثانية — اسحب بالفأرة للتكبير أو انقر مرتين لإعادة الضبط</h2>
      <span id="modeBadge" class="sub mono" dir="ltr"></span>
    </div>
    <div class="toolbar">
      <button type="button" onclick="resetZoom()">كامل الجلسة</button>
      <button type="button" onclick="setZoomRange(6*3600+30*60, 8*3600+30*60)">دخول الذروة (18:30–20:30)</button>
      <button type="button" onclick="setZoomRange(10*3600+45*60, 11*3600+30*60)">نافذة 23:00 (22:45–23:30)</button>
      <button type="button" onclick="setZoomRange(10*3600+50*60, 11*3600+5*60)">تكبير 15 دقيقة (22:50–23:05)</button>
      <span class="sub">نطاق مخصص:</span>
      <input type="text" id="inStart" class="mono" dir="ltr" value="22:50:00" />
      <span class="sub">إلى</span>
      <input type="text" id="inEnd" class="mono" dir="ltr" value="23:05:00" />
      <button type="button" onclick="applyCustomRange()">تطبيق</button>
      <button type="button" onclick="renderSecondTable()">جدول الثواني</button>
      <button type="button" class="btn-accent" onclick="exportChartPng()">حفظ الرسم كصورة PNG</button>
    </div>

    <div class="preset-bar">
      <span class="sub">تصفية سريعة للأهداف:</span>
      <button type="button" class="preset-btn active" onclick="applyTargetPreset('all', this)">الكل</button>
      <button type="button" class="preset-btn" onclick="applyTargetPreset('eu_final', this)">أوروبا النهائية فقط</button>
      <button type="button" class="preset-btn" onclick="applyTargetPreset('domestic', this)">محلي فقط</button>
      <button type="button" class="preset-btn" onclick="applyTargetPreset('no_hops', this)">إخفاء قفزات العبور *</button>
    </div>

    <div id="chips" class="chips"></div>

    <div class="canvas-box">
      <div class="chart-label">
        <span>زمن الاستجابة بالمللي ثانية (وسيط الدقيقة / بالثانية عند التكبير)</span>
        <span dir="ltr" class="mono">RTT (ms) &bull; Peak Band 19:00–23:00</span>
      </div>
      <canvas id="rttCanvas" height="330"></canvas>
      <div class="chart-label loss-lbl">
        <span id="lossTitleAr">نسبة فقدان الحزم</span>
        <span id="lossTitleEn" dir="ltr" class="mono">Packet Loss (%)</span>
      </div>
      <canvas id="lossCanvas" height="125"></canvas>
      <div id="tooltip"></div>
    </div>

    <div id="secTableContainer" class="sec-table-box" style="display:none"></div>
  </section>

  <section>
    <h2>ملخص الأهداف ونطاقات التحول التقريبية (Descriptive Transition Windows)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>الهدف والمسار</th>
            <th>العينات النظيفة</th>
            <th>المرجع</th>
            <th>الذروة وسيط (19–23)</th>
            <th>خارج الذروة وسيط</th>
            <th>أسوأ ساعة (18–02)</th>
            <th>فقدان الشبكة</th>
            <th>نطاق التحول — الدخول</th>
            <th>نطاق التحول — الخروج</th>
          </tr>
        </thead>
        <tbody>
          {''.join(summary_rows_html)}
        </tbody>
      </table>
    </div>
    <p class="sub" style="margin-top:10px">
      النطاقات المعروضة هي نطاقات تحول وصفية تقريبية (محسوبة بوسيط الدقائق وإعادة المعاينة الكتلية ومدى التدرّج 10–90% مع منع التقدير عبر الانقطاعات أو تغيّرات المسار). الأهداف الموسومة بـ <span dir="ltr" class="badge-hop">HOP</span> قفزات راوترات وسطى وتُستبعد من إحصاءات التزامن النهائية.
    </p>
  </section>

  <!-- Layer 2: Collapsed Expert Drawer (Data Quality + Raw PTR/rDNS + Multi-Day) -->
  <details class="expert-drawer">
    <summary>
      <span>عرض التفاصيل الهندسية الكاملة وجودة البيانات — للمختصين</span>
      <span class="sub">انقر للفتح أو الإغلاق</span>
    </summary>
    {data_quality_html}
    {route_section_html}
    <div style="margin-top:18px">
      <h3 style="margin:0 0 10px;font-size:0.98rem;color:#fff">مقارنة الجلسات المسائية المتتالية</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>جلسة المساء</th>
              <th>النطاق المسجل</th>
              <th>تغطية المساء</th>
              <th>عقدة كلودفلير</th>
              <th>وسيط الدخول</th>
              <th>وسيط الخروج</th>
              <th>تباعد الخروج</th>
              <th>الحالة</th>
            </tr>
          </thead>
          <tbody>
            {''.join(multiday_rows_html)}
          </tbody>
        </table>
      </div>
    </div>
  </details>
</div>

<script>
const DATA = {payload_json};
const META = {meta_json};
const NOON = 43200;
const PEAK_S = 7 * 3600;
const PEAK_E = 11 * 3600;
const visible = {{}};
DATA.ordered_ids.forEach(id => visible[id] = true);

let viewStart = DATA.start_sec;
let viewEnd = Math.max(DATA.start_sec + 60, DATA.end_sec);
let dragStartX = null;
let dragCurX = null;
let hoverSec = null;

function selectCrumbTab(panelId, btn) {{
  document.querySelectorAll('.crumb-panel').forEach(el => el.classList.remove('active'));
  if (btn && btn.parentElement) {{
    btn.parentElement.querySelectorAll('.preset-btn').forEach(el => el.classList.remove('active'));
  }}
  const target = document.getElementById(panelId);
  if (target) target.classList.add('active');
  if (btn) btn.classList.add('active');
}}

function selectRouteTab(panelId, btn) {{
  document.querySelectorAll('.route-panel').forEach(el => el.classList.remove('active'));
  document.querySelectorAll('.route-tab').forEach(el => el.classList.remove('active'));
  const target = document.getElementById(panelId);
  if (target) target.classList.add('active');
  if (btn) btn.classList.add('active');
}}

function applyTargetPreset(mode, btn) {{
  const bar = btn ? btn.parentElement : null;
  if (bar) bar.querySelectorAll('.preset-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  DATA.ordered_ids.forEach(id => {{
    const t = DATA.targets[id];
    if (mode === 'all') visible[id] = true;
    else if (mode === 'eu_final') visible[id] = (t.layer === 'eu_final');
    else if (mode === 'domestic') visible[id] = (t.layer === 'control' || t.layer === 'domestic_cdn' || t.layer === 'domestic_host');
    else if (mode === 'no_hops') visible[id] = !t.is_router_hop;
  }});
  buildChips();
  drawAll();
}}

function hms(sessionSec) {{
  const wall = ((Math.round(sessionSec) + NOON) % 86400 + 86400) % 86400;
  const h = String(Math.floor(wall / 3600)).padStart(2, '0');
  const m = String(Math.floor((wall % 3600) / 60)).padStart(2, '0');
  const s = String(wall % 60).padStart(2, '0');
  return `${{h}}:${{m}}:${{s}}`;
}}

function parseWallHmsToSession(str) {{
  const p = str.trim().split(':').map(Number);
  if (p.length < 2 || p.some(isNaN)) return null;
  const wall = (p[0] || 0) * 3600 + (p[1] || 0) * 60 + (p[2] || 0);
  return wall >= NOON ? (wall - NOON) : (wall + NOON);
}}

function lowerBound(arr, target) {{
  let lo = 0, hi = arr.length;
  while (lo < hi) {{
    const mid = (lo + hi) >> 1;
    if (arr[mid] < target) lo = mid + 1;
    else hi = mid;
  }}
  return lo;
}}

function niceYAxis(rawMax) {{
  const steps = [10, 20, 25, 50, 100, 200, 250, 500];
  let step = 50;
  for (const s of steps) {{
    if (rawMax / s <= 5.5) {{ step = s; break; }}
  }}
  const top = Math.max(step * 4, Math.ceil(rawMax / step) * step);
  return {{ step, top }};
}}

function buildChips() {{
  const box = document.getElementById('chips');
  box.textContent = '';
  DATA.ordered_ids.forEach(id => {{
    const t = DATA.targets[id];
    const el = document.createElement('div');
    el.className = 'chip' + (visible[id] ? '' : ' off');
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.style.background = t.color;
    const lbl = document.createElement('span');
    lbl.textContent = t.label_ar;
    const ipEl = document.createElement('span');
    ipEl.dir = 'ltr';
    ipEl.className = 'mono sub';
    ipEl.textContent = t.ip;
    el.append(dot, lbl, ipEl);
    el.onclick = () => {{
      visible[id] = !visible[id];
      el.classList.toggle('off', !visible[id]);
      drawAll();
    }};
    box.appendChild(el);
  }});
}}

function resetZoom() {{
  viewStart = DATA.start_sec;
  viewEnd = Math.max(DATA.start_sec + 60, DATA.end_sec);
  syncInputs();
  drawAll();
}}

function setZoomRange(a, b) {{
  viewStart = Math.max(0, Math.min(a, b));
  viewEnd = Math.min(86399, Math.max(a, b));
  if (viewEnd - viewStart < 10) viewEnd = Math.min(86399, viewStart + 10);
  syncInputs();
  drawAll();
}}

function zoomAround(centerSec, halfWin) {{ setZoomRange(centerSec - halfWin, centerSec + halfWin); }}

function applyCustomRange() {{
  const a = parseWallHmsToSession(document.getElementById('inStart').value);
  const b = parseWallHmsToSession(document.getElementById('inEnd').value);
  if (a !== null && b !== null && b > a) setZoomRange(a, b);
}}

function syncInputs() {{
  document.getElementById('inStart').value = hms(viewStart);
  document.getElementById('inEnd').value = hms(viewEnd);
}}

const PAD = {{ left: 62, right: 18, top: 24, bottom: 26 }};

function drawPill(ctx, text, x, y, bg, border, fg) {{
  ctx.save();
  ctx.direction = 'ltr';
  ctx.font = 'bold 11px Consolas, monospace';
  const tw = ctx.measureText(text).width;
  const pw = tw + 12, ph = 18;
  ctx.fillStyle = bg;
  ctx.strokeStyle = border;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.roundRect(x, y, pw, ph, 5);
  ctx.fill();
  ctx.stroke();
  ctx.fillStyle = fg;
  ctx.textAlign = 'left';
  ctx.fillText(text, x + 6, y + 13);
  ctx.restore();
}}

function drawAll() {{
  const rttCanvas = document.getElementById('rttCanvas');
  const lossCanvas = document.getElementById('lossCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(320, rttCanvas.parentElement.clientWidth - 24);
  const hR = 330, hL = 125;
  rttCanvas.width = Math.round(w * dpr); rttCanvas.height = Math.round(hR * dpr); rttCanvas.style.height = hR + 'px';
  lossCanvas.width = Math.round(w * dpr); lossCanvas.height = Math.round(hL * dpr); lossCanvas.style.height = hL + 'px';

  const ctxR = rttCanvas.getContext('2d');
  const ctxL = lossCanvas.getContext('2d');
  ctxR.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctxL.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctxR.direction = 'ltr';
  ctxL.direction = 'ltr';

  const plotW = w - PAD.left - PAD.right;
  const plotHR = hR - PAD.top - PAD.bottom;
  const plotHL = hL - 14 - PAD.bottom;
  const span = Math.max(1, viewEnd - viewStart);
  const perSecondMode = span <= 1800;

  document.getElementById('modeBadge').textContent =
    `${{hms(viewStart)}} -> ${{hms(viewEnd)}} | ${{perSecondMode ? '1-SECOND MODE' : '1-MINUTE MEDIAN OVERVIEW'}}`;
  document.getElementById('lossTitleAr').textContent = perSecondMode ? 'أحداث فقدان الحزم بالثانية' : 'نسبة فقدان الحزم (كل دقيقة)';
  document.getElementById('lossTitleEn').textContent = perSecondMode ? 'Per-Second TIMEOUT / NET_ERR Markers' : 'Packet Loss (%)';

  const xOf = (s) => PAD.left + ((s - viewStart) / span) * plotW;

  let rawMaxRtt = 80;
  DATA.ordered_ids.forEach(id => {{
    if (!visible[id]) return;
    const t = DATA.targets[id];
    if (perSecondMode) {{
      const i0 = lowerBound(t.sec, viewStart);
      for (let i = i0; i < t.sec.length && t.sec[i] <= viewEnd; i++) {{
        if (t.rtt[i] >= 0) rawMaxRtt = Math.max(rawMaxRtt, t.rtt[i] / 10);
      }}
    }} else {{
      t.buckets.forEach(b => {{
        const v = b.med !== null && b.med !== undefined ? b.med : b.avg;
        if (b.sec >= viewStart - 60 && b.sec <= viewEnd + 60 && v !== null) {{
          rawMaxRtt = Math.max(rawMaxRtt, v);
        }}
      }});
    }}
  }});
  const yAxis = niceYAxis(rawMaxRtt * 1.08);
  const maxRtt = yAxis.top;

  ctxR.fillStyle = '#0b0f17'; ctxR.fillRect(0, 0, w, hR);
  ctxL.fillStyle = '#0b0f17'; ctxL.fillRect(0, 0, w, hL);

  // Softly shaded Peak Window Band (19:00 - 23:00)
  const pkA = Math.max(viewStart, PEAK_S);
  const pkB = Math.min(viewEnd, PEAK_E);
  if (pkB > pkA) {{
    const xA = xOf(pkA), xB = xOf(pkB);
    ctxR.fillStyle = 'rgba(244, 63, 94, 0.055)';
    ctxR.fillRect(xA, PAD.top, xB - xA, plotHR);
    ctxL.fillStyle = 'rgba(244, 63, 94, 0.055)';
    ctxL.fillRect(xA, 14, xB - xA, plotHL);
  }}

  // Clean round horizontal gridlines (10 / 25 / 50 / 100 ms steps)
  ctxR.strokeStyle = '#1e293b'; ctxR.lineWidth = 1;
  ctxR.fillStyle = '#94a3b8'; ctxR.font = '11px Consolas, monospace'; ctxR.textAlign = 'right';
  for (let val = 0; val <= maxRtt; val += yAxis.step) {{
    const y = PAD.top + plotHR - (val / maxRtt) * plotHR;
    ctxR.beginPath(); ctxR.moveTo(PAD.left, y); ctxR.lineTo(w - PAD.right, y); ctxR.stroke();
    ctxR.fillText(`${{val}} ms`, PAD.left - 8, y + 4);
  }}

  // Vertical gridlines & centered X-axis time ticks
  const ticks = Math.min(8, Math.max(4, Math.floor(plotW / 115)));
  ctxR.textAlign = 'center'; ctxL.textAlign = 'center';
  ctxR.font = '11px Consolas, monospace'; ctxL.font = '11px Consolas, monospace';
  for (let i = 0; i <= ticks; i++) {{
    const s = viewStart + (span / ticks) * i;
    const x = xOf(s);
    ctxR.strokeStyle = '#172033'; ctxR.beginPath(); ctxR.moveTo(x, PAD.top); ctxR.lineTo(x, PAD.top + plotHR); ctxR.stroke();
    ctxL.strokeStyle = '#172033'; ctxL.beginPath(); ctxL.moveTo(x, 14); ctxL.lineTo(x, 14 + plotHL); ctxL.stroke();
    const tx = Math.min(w - 34, Math.max(PAD.left + 26, x));
    ctxR.fillStyle = '#94a3b8'; ctxR.fillText(hms(s), tx, hR - 7);
    ctxL.fillStyle = '#94a3b8'; ctxL.fillText(hms(s), tx, hL - 7);
  }}

  // 23:00:00 visual reference line
  const s23 = 11 * 3600;
  if (s23 >= viewStart && s23 <= viewEnd) {{
    const x23 = xOf(s23);
    [[ctxR, PAD.top, PAD.top + plotHR], [ctxL, 14, 14 + plotHL]].forEach(([c, y1, y2]) => {{
      c.save(); c.strokeStyle = '#f43f5e'; c.setLineDash([5, 4]); c.lineWidth = 1.5;
      c.beginPath(); c.moveTo(x23, y1); c.lineTo(x23, y2); c.stroke(); c.restore();
    }});
    const pillX = (x23 + 76 > w - PAD.right) ? (x23 - 74) : (x23 + 6);
    drawPill(ctxR, '23:00:00', pillX, PAD.top + 4, 'rgba(31,18,32,0.92)', '#f43f5e', '#fda4af');
  }}

  DATA.colo_shifts.forEach(ev => {{
    if (ev.sec >= viewStart && ev.sec <= viewEnd) {{
      const x = xOf(ev.sec);
      ctxR.save(); ctxR.strokeStyle = '#38bdf8'; ctxR.setLineDash([3, 3]);
      ctxR.beginPath(); ctxR.moveTo(x, PAD.top); ctxR.lineTo(x, PAD.top + plotHR); ctxR.stroke(); ctxR.restore();
      const px = (x + 80 > w - PAD.right) ? (x - 76) : (x + 5);
      drawPill(ctxR, `${{ev.prev}}->${{ev.curr}}`, px, PAD.top + 26, 'rgba(12,26,42,0.92)', '#38bdf8', '#7dd3fc');
    }}
  }});

  DATA.sleep_gaps.forEach(ev => {{
    if (ev.sec >= viewStart && ev.sec <= viewEnd) {{
      const x = xOf(ev.sec);
      ctxR.save(); ctxR.strokeStyle = '#f59e0b'; ctxR.setLineDash([2, 3]);
      ctxR.beginPath(); ctxR.moveTo(x, PAD.top); ctxR.lineTo(x, PAD.top + plotHR); ctxR.stroke(); ctxR.restore();
      drawPill(ctxR, 'GAP', x + 4, PAD.top + 48, 'rgba(38,24,10,0.92)', '#f59e0b', '#fcd34d');
    }}
  }});

  const yR = (ms) => PAD.top + plotHR - (ms / maxRtt) * plotHR;

  // RTT curves (1-min median in overview mode, exact 1s in zoom mode)
  DATA.ordered_ids.forEach(id => {{
    if (!visible[id]) return;
    const t = DATA.targets[id];
    ctxR.strokeStyle = t.color; ctxR.fillStyle = t.color;
    ctxR.lineWidth = perSecondMode ? 1.5 : 1.85;

    if (perSecondMode) {{
      const i0 = lowerBound(t.sec, viewStart);
      ctxR.beginPath();
      let started = false, prevS = -999;
      for (let i = i0; i < t.sec.length && t.sec[i] <= viewEnd; i++) {{
        const s = t.sec[i], r = t.rtt[i];
        if (r < 0) {{ started = false; continue; }}
        const x = xOf(s), y = yR(r / 10);
        if (!started || (s - prevS) > 3) {{ ctxR.moveTo(x, y); started = true; }}
        else ctxR.lineTo(x, y);
        prevS = s;
      }}
      ctxR.stroke();
      if (span <= 360) {{
        for (let i = i0; i < t.sec.length && t.sec[i] <= viewEnd; i++) {{
          if (t.rtt[i] >= 0) {{
            ctxR.beginPath(); ctxR.arc(xOf(t.sec[i]), yR(t.rtt[i] / 10), 2.3, 0, Math.PI * 2); ctxR.fill();
          }}
        }}
      }}
    }} else {{
      ctxR.beginPath();
      let started = false, prevM = -999;
      t.buckets.forEach(b => {{
        const v = (b.med !== null && b.med !== undefined) ? b.med : b.avg;
        if (b.sec < viewStart - 60 || b.sec > viewEnd + 60 || v === null) return;
        const x = xOf(b.sec), y = yR(v);
        if (!started || (b.min - prevM) > 2) {{ ctxR.moveTo(x, y); started = true; }}
        else ctxR.lineTo(x, y);
        prevM = b.min;
      }});
      ctxR.stroke();
    }}
  }});

  // Loss / Timeout canvas
  ctxL.fillStyle = '#94a3b8'; ctxL.font = '11px Consolas, monospace'; ctxL.textAlign = 'right';
  if (perSecondMode) {{
    ctxL.fillText('DROP', PAD.left - 8, 26);
    const visIds = DATA.ordered_ids.filter(id => visible[id]);
    const laneH = plotHL / Math.max(1, visIds.length);
    visIds.forEach((id, idx) => {{
      const t = DATA.targets[id];
      const yTop = 14 + idx * laneH;
      ctxL.fillStyle = t.color;
      const i0 = lowerBound(t.sec, viewStart);
      for (let i = i0; i < t.sec.length && t.sec[i] <= viewEnd; i++) {{
        if (t.rtt[i] === -1 || t.rtt[i] === -3) {{
          ctxL.fillRect(xOf(t.sec[i]) - 1, yTop + 1, Math.max(2, plotW / span), Math.max(3, laneH - 2));
        }}
      }}
    }});
  }} else {{
    let maxLoss = 10;
    DATA.ordered_ids.forEach(id => {{
      if (!visible[id]) return;
      DATA.targets[id].buckets.forEach(b => {{
        if (b.sec >= viewStart && b.sec <= viewEnd) maxLoss = Math.max(maxLoss, b.loss_pct);
      }});
    }});
    maxLoss = Math.min(100, Math.ceil(maxLoss / 5) * 5);
    ctxL.strokeStyle = '#1e293b'; ctxL.lineWidth = 1;
    [0, 0.5, 1].forEach(frac => {{
      const y = 14 + plotHL - frac * plotHL;
      ctxL.beginPath(); ctxL.moveTo(PAD.left, y); ctxL.lineTo(w - PAD.right, y); ctxL.stroke();
      ctxL.fillText(`${{Math.round(maxLoss * frac)}}%`, PAD.left - 8, y + 4);
    }});
    DATA.ordered_ids.forEach(id => {{
      if (!visible[id]) return;
      const t = DATA.targets[id];
      ctxL.strokeStyle = t.color; ctxL.lineWidth = 1.65;
      ctxL.beginPath();
      let started = false, prevM = -999;
      t.buckets.forEach(b => {{
        if (b.sec < viewStart - 60 || b.sec > viewEnd + 60) return;
        const x = xOf(b.sec);
        const y = 14 + plotHL - (b.loss_pct / maxLoss) * plotHL;
        if (!started || (b.min - prevM) > 2) {{ ctxL.moveTo(x, y); started = true; }}
        else ctxL.lineTo(x, y);
        prevM = b.min;
      }});
      ctxL.stroke();
    }});
  }}

  if (hoverSec !== null && hoverSec >= viewStart && hoverSec <= viewEnd && dragStartX === null) {{
    const hx = xOf(hoverSec);
    [[ctxR, PAD.top, PAD.top + plotHR], [ctxL, 14, 14 + plotHL]].forEach(([c, y1, y2]) => {{
      c.save(); c.strokeStyle = 'rgba(148, 163, 184, 0.55)'; c.setLineDash([3, 3]); c.lineWidth = 1;
      c.beginPath(); c.moveTo(hx, y1); c.lineTo(hx, y2); c.stroke(); c.restore();
    }});
  }}

  if (dragStartX !== null && dragCurX !== null) {{
    const x1 = Math.min(dragStartX, dragCurX), x2 = Math.max(dragStartX, dragCurX);
    ctxR.fillStyle = 'rgba(56,189,248,0.18)'; ctxR.fillRect(x1, PAD.top, x2 - x1, plotHR);
    ctxR.strokeStyle = '#38bdf8'; ctxR.strokeRect(x1, PAD.top, x2 - x1, plotHR);
  }}
}}

function exportChartPng() {{
  const rttCanvas = document.getElementById('rttCanvas');
  const lossCanvas = document.getElementById('lossCanvas');
  const dpr = window.devicePixelRatio || 1;
  const w = rttCanvas.width;
  const hdrH = Math.round(62 * dpr);
  const gapH = Math.round(24 * dpr);
  const totalH = hdrH + rttCanvas.height + gapH + lossCanvas.height + Math.round(16 * dpr);

  const out = document.createElement('canvas');
  out.width = w; out.height = totalH;
  const ctx = out.getContext('2d');
  ctx.direction = 'ltr';
  ctx.fillStyle = '#0b0f17';
  ctx.fillRect(0, 0, w, totalH);

  ctx.fillStyle = '#e2e8f0';
  ctx.font = `bold ${{Math.round(15 * dpr)}}px Consolas, monospace`;
  ctx.fillText(`FTTH-DZ Peak Monitor | ${{META.day}} | ${{META.wilaya}} | colo=${{META.colos}}`, Math.round(16 * dpr), Math.round(24 * dpr));

  const visList = DATA.ordered_ids.filter(id => visible[id]);
  let lx = Math.round(16 * dpr), ly = Math.round(46 * dpr);
  ctx.font = `${{Math.round(11 * dpr)}}px Consolas, monospace`;
  visList.forEach(id => {{
    const t = DATA.targets[id];
    ctx.fillStyle = t.color;
    ctx.fillRect(lx, ly - Math.round(8 * dpr), Math.round(10 * dpr), Math.round(10 * dpr));
    ctx.fillStyle = '#cbd5e1';
    ctx.fillText(id, lx + Math.round(14 * dpr), ly);
    lx += Math.round((ctx.measureText(id).width + 28 * dpr));
  }});

  ctx.drawImage(rttCanvas, 0, hdrH);
  ctx.fillStyle = '#94a3b8';
  ctx.font = `${{Math.round(11 * dpr)}}px Consolas, monospace`;
  ctx.fillText('Packet Loss (%) / Timeouts', Math.round(16 * dpr), hdrH + rttCanvas.height + Math.round(16 * dpr));
  ctx.drawImage(lossCanvas, 0, hdrH + rttCanvas.height + gapH);

  const link = document.createElement('a');
  link.download = `ftth_chart_${{META.day}}.png`;
  link.href = out.toDataURL('image/png');
  link.click();
}}

function setupInteraction() {{
  const cR = document.getElementById('rttCanvas');
  const cL = document.getElementById('lossCanvas');
  const box = cR.parentElement;
  const tip = document.getElementById('tooltip');

  function secFromClientX(canvasEl, clientX) {{
    const rect = canvasEl.getBoundingClientRect();
    const x = clientX - rect.left;
    const plotW = rect.width - PAD.left - PAD.right;
    const frac = Math.max(0, Math.min(1, (x - PAD.left) / plotW));
    return viewStart + frac * (viewEnd - viewStart);
  }}

  cR.addEventListener('mousedown', e => {{
    const rect = cR.getBoundingClientRect();
    dragStartX = e.clientX - rect.left; dragCurX = dragStartX;
    tip.style.display = 'none';
  }});

  window.addEventListener('mouseup', e => {{
    if (dragStartX === null) return;
    const rect = cR.getBoundingClientRect();
    const endX = e.clientX - rect.left;
    if (Math.abs(endX - dragStartX) > 12) {{
      const s1 = secFromClientX(cR, rect.left + Math.min(dragStartX, endX));
      const s2 = secFromClientX(cR, rect.left + Math.max(dragStartX, endX));
      setZoomRange(Math.floor(s1), Math.ceil(s2));
    }}
    dragStartX = null; dragCurX = null; drawAll();
  }});

  function handleMove(canvasEl, e) {{
    const rect = canvasEl.getBoundingClientRect();
    const boxRect = box.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const yBox = e.clientY - boxRect.top;
    if (dragStartX !== null) {{ dragCurX = e.clientX - cR.getBoundingClientRect().left; drawAll(); return; }}
    if (x < PAD.left || x > rect.width - PAD.right) {{
      tip.style.display = 'none';
      if (hoverSec !== null) {{ hoverSec = null; drawAll(); }}
      return;
    }}
    const s = Math.round(secFromClientX(canvasEl, e.clientX));
    hoverSec = s;
    drawAll();

    tip.textContent = '';
    const hdr = document.createElement('div');
    hdr.dir = 'ltr'; hdr.className = 'mono';
    hdr.style.cssText = 'font-weight:700;color:#38bdf8;margin-bottom:5px;border-bottom:1px solid #1f2d42;padding-bottom:3px';
    hdr.textContent = hms(s);
    tip.appendChild(hdr);

    DATA.ordered_ids.forEach(id => {{
      if (!visible[id]) return;
      const t = DATA.targets[id];
      const idx = lowerBound(t.sec, s);
      let best = idx;
      if (idx > 0 && (idx >= t.sec.length || Math.abs(t.sec[idx - 1] - s) < Math.abs(t.sec[idx] - s))) best = idx - 1;
      let valStr = '--', col = '#94a3b8';
      if (best >= 0 && best < t.sec.length && Math.abs(t.sec[best] - s) <= 2) {{
        const r = t.rtt[best];
        if (r === -1) {{ valStr = 'TIMEOUT'; col = '#fb7185'; }}
        else if (r === -3) {{ valStr = 'NET_ERR'; col = '#fb7185'; }}
        else if (r === -2) {{ valStr = 'LOCAL_ERR'; col = '#f59e0b'; }}
        else {{ valStr = (r / 10).toFixed(1) + ' ms'; col = '#e2e8f0'; }}
      }}
      const row = document.createElement('div');
      row.style.cssText = 'display:flex;justify-content:space-between;gap:12px;line-height:1.45';
      const left = document.createElement('span'); left.dir = 'ltr'; left.className = 'mono'; left.style.color = t.color; left.textContent = t.id;
      const right = document.createElement('span'); right.dir = 'ltr'; right.className = 'mono';
      right.style.cssText = `color:${{col}};font-weight:700`; right.textContent = valStr;
      row.append(left, right);
      tip.appendChild(row);
    }});

    tip.style.display = 'block';
    const xBox = e.clientX - boxRect.left;
    const tipW = tip.offsetWidth || 230;
    const tipH = tip.offsetHeight || 160;
    const leftPos = (xBox + tipW + 18 > boxRect.width) ? (xBox - tipW - 14) : (xBox + 14);
    const topPos = Math.max(10, Math.min(boxRect.height - tipH - 10, yBox - 20));
    tip.style.left = Math.max(10, leftPos) + 'px';
    tip.style.top = topPos + 'px';
  }}

  function handleLeave() {{
    tip.style.display = 'none';
    if (hoverSec !== null) {{ hoverSec = null; drawAll(); }}
  }}

  cR.addEventListener('mousemove', e => handleMove(cR, e));
  cL.addEventListener('mousemove', e => handleMove(cL, e));
  cR.addEventListener('mouseleave', handleLeave);
  cL.addEventListener('mouseleave', handleLeave);
  cR.addEventListener('dblclick', () => resetZoom());
  cL.addEventListener('dblclick', () => resetZoom());
  window.addEventListener('resize', drawAll);
}}

function renderSecondTable() {{
  const box = document.getElementById('secTableContainer');
  box.textContent = '';
  const a = Math.floor(viewStart);
  const b = Math.min(Math.ceil(viewEnd), a + 600);
  const visIds = DATA.ordered_ids.filter(id => visible[id]);

  const maps = {{}};
  visIds.forEach(id => {{
    const m = new Map();
    const t = DATA.targets[id];
    const i0 = lowerBound(t.sec, a);
    for (let i = i0; i < t.sec.length && t.sec[i] <= b; i++) m.set(t.sec[i], t.rtt[i]);
    maps[id] = m;
  }});

  if (Math.ceil(viewEnd) > b) {{
    const note = document.createElement('div');
    note.className = 'sub';
    note.style.padding = '8px 10px';
    note.textContent = 'تم عرض أول 600 ثانية فقط من النافذة — صغّر النافذة لمراجعة ثوان لاحقة.';
    box.appendChild(note);
  }}

  const table = document.createElement('table');
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  const th0 = document.createElement('th'); th0.textContent = 'الثانية'; hr.appendChild(th0);
  visIds.forEach(id => {{
    const th = document.createElement('th'); th.dir = 'ltr'; th.className = 'mono'; th.textContent = id; hr.appendChild(th);
  }});
  thead.appendChild(hr);
  table.appendChild(thead);

  const tbody = document.createElement('tbody');
  let rowCount = 0;
  for (let s = a; s <= b; s++) {{
    let any = false;
    const tr = document.createElement('tr');
    const td0 = document.createElement('td'); td0.dir = 'ltr'; td0.className = 'mono'; td0.textContent = hms(s); tr.appendChild(td0);
    visIds.forEach(id => {{
      const td = document.createElement('td'); td.dir = 'ltr';
      const v = maps[id].get(s);
      if (v === undefined) {{ td.className = 'mono muted'; td.textContent = '--'; }}
      else if (v === -1) {{ any = true; td.className = 'mono bad'; td.textContent = 'TIMEOUT'; }}
      else if (v === -3) {{ any = true; td.className = 'mono bad'; td.textContent = 'NET_ERR'; }}
      else if (v === -2) {{ any = true; td.className = 'mono warn'; td.textContent = 'ERR'; }}
      else {{ any = true; td.className = 'mono'; td.textContent = (v / 10).toFixed(1); }}
      tr.appendChild(td);
    }});
    if (any) {{ tbody.appendChild(tr); rowCount++; }}
  }}
  if (rowCount === 0) {{
    const tr = document.createElement('tr');
    const td = document.createElement('td'); td.colSpan = visIds.length + 1;
    td.textContent = 'لا توجد عينات في هذه النافذة';
    tr.appendChild(td); tbody.appendChild(tr);
  }}
  table.appendChild(tbody);
  box.appendChild(table);
  box.style.display = 'block';
}}

buildChips();
syncInputs();
setupInteraction();
drawAll();
</script>
</body>
</html>
"""


def build_compact_summary_json(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build a privacy-safe compact summary JSON (~8 KB) for multi-wilaya analysis."""
    targets_summary: Dict[str, Any] = {}
    for tid in report["ordered_ids"]:
        tr = report["targets"][tid]
        ip_out = str(tr["ip"])
        if tid == "home_ont" and ip_out:
            ip_out = mask_ipv4(ip_out, keep_octets=2)
        targets_summary[tid] = {
            "ip": ip_out,
            "layer": tr["layer"],
            "corridor": tr.get("corridor"),
            "is_router_hop": tr["is_router_hop"],
            "sent": tr["sent"],
            "timeouts": tr.get("timeouts", tr["lost"]),
            "remote_errors": tr.get("remote_errors", 0),
            "local_errors": tr["local_errors"],
            "excluded_local_samples": tr["excluded_local_samples"],
            "excluded_wan_reconnect_samples": tr.get("excluded_wan_reconnect_samples", 0),
            "excluded_wan_outage_samples": tr.get("excluded_wan_outage_samples", 0),
            "excluded_dead_samples": tr.get("excluded_dead_samples", 0),
            "dead_intervals": tr.get("dead_intervals", []),
            "loss_pct": tr["loss_pct"],
            "baseline_ms": tr["baseline_ms"],
            "med_ms": tr.get("med_ms"),
            "avg_ms": tr["avg_ms"],
            "p95_ms": tr["p95_ms"],
            "max_ms": tr["max_ms"],
            "peak_med_ms": tr.get("peak_med_ms"),
            "peak_avg_ms": tr["peak_avg_ms"],
            "peak_loss_pct": tr["peak_loss_pct"],
            "offpeak_med_ms": tr.get("offpeak_med_ms"),
            "offpeak_avg_ms": tr["offpeak_avg_ms"],
            "offpeak_loss_pct": tr["offpeak_loss_pct"],
            "worst_peak_hour": tr.get("worst_peak_hour"),
            "segment_count": tr.get("segment_count", 1),
            "entry_status": tr["transitions"].get("entry_status", "NONE"),
            "exit_status": tr["transitions"].get("exit_status", "NONE"),
            "primary_entry": tr["transitions"].get("primary_entry"),
            "primary_exit": tr["transitions"].get("primary_exit"),
        }
    return {
        "schema_version": "1.4",
        "timezone": "UTC+01:00",
        "session_date": report["session_date"],
        "participant": report.get("participant", {}),
        "masked_subnets": report.get("masked_subnets", []),
        "hop2_ips": [mask_ipv4(ip, keep_octets=2) for ip in report.get("hop2_ips", [])],
        "detected_transits": report.get("detected_transits", []),
        "vpn_or_warp_detected": bool(report.get("vpn_or_warp_detected", False)),
        "colos_seen": report.get("colos_seen", []),
        "evening_coverage_pct": report.get("evening_coverage_pct", 0.0),
        "excluded_local_secs": report.get("excluded_local_secs", 0),
        "excluded_wan_reconnect_secs": report.get("excluded_wan_reconnect_secs", 0),
        "wan_outage_secs": report.get("wan_outage_secs", 0),
        "eu_worst_peak_hour": report.get("eu_worst_peak_hour"),
        "corridor_summary": report.get("corridor_summary", []),
        "corridor_outages": report.get("corridor_outages", []),
        "sleep_gap_count": len(report.get("sleep_gaps", [])),
        "span_hms": [session_sec_to_hms(report["start_sec"]), session_sec_to_hms(report["end_sec"])],
        "colo_shift_count": len(report.get("colo_shifts", [])),
        "ttl_shift_count": len(report.get("ttl_shifts", [])),
        "quality": report.get("quality", {}),
        "exit_timeline": report.get("exit_timeline", []),
        "sync": report["sync"],
        "targets": targets_summary,
    }


def _mask_ip_maybe(val: Any, keep_octets: int = 2) -> Optional[str]:
    if val in (None, "", "*"):
        return val
    return mask_ipv4(str(val), keep_octets=keep_octets)


def _extract_participant_prefixes16(meta_paths: List[Path]) -> Set[str]:
    """Collect participant public /16 prefixes from cf_trace, session_start gateway, and route_snapshot hops <= 3."""
    prefixes: Set[str] = set()
    for ev in _read_raw_meta_events(meta_paths):
        etype = str(ev.get("event_type", ""))
        if etype == "cf_trace":
            for k in ("ip", "prev_ip"):
                p16 = _ipv4_prefix16(ev.get(k))
                if p16:
                    prefixes.add(p16)
        elif etype == "route_snapshot":
            for k in ("hop2_ip", "hop3_ip", "bng_ip"):
                p16 = _ipv4_prefix16(ev.get(k))
                if p16:
                    prefixes.add(p16)
            traces = ev.get("traces")
            if isinstance(traces, dict):
                for hops in traces.values():
                    if not isinstance(hops, list):
                        continue
                    for h in hops:
                        if isinstance(h, dict) and _safe_int(h.get("hop"), 0) <= 3:
                            p16 = _ipv4_prefix16(h.get("ip"))
                            if p16:
                                prefixes.add(p16)
        elif etype == "session_start":
            p16 = _ipv4_prefix16(ev.get("auto_gateway_ip"))
            if p16:
                prefixes.add(p16)
    return prefixes


def _sanitize_meta_record(
    ev: Dict[str, Any],
    participant_prefixes16: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Strict allowlist privacy sanitizer across all meta event types.

    Masks subscriber public IPs, auto_gateway_ip / home_ont, hop2_ip, hop3_ip, bng_ip,
    traceroute hops <= 3, and any intermediate hop inside the participant's /16 prefix
    (ip masked to /16 and rdns cleared). Hops >= 4 outside the participant's /16 (AT
    internal core 172.29.x / 172.17.x and international Tier-1 routers) are preserved
    for peering diagnostics. Unknown fields are dropped.
    """
    etype = str(ev.get("event_type", ""))
    out: Dict[str, Any] = {
        "timestamp_local": str(ev.get("timestamp_local", "")),
        "epoch_ms": _safe_int(ev.get("epoch_ms"), 0),
        "event_type": etype,
    }
    if ev.get("session_id"):
        out["session_id"] = str(ev["session_id"])

    if etype == "cf_trace":
        out["ip"] = _mask_ip_maybe(ev.get("ip"), 2)
        out["ip_masked"] = True
        if ev.get("prev_ip"):
            out["prev_ip"] = _mask_ip_maybe(ev.get("prev_ip"), 2)
        out["colo"] = str(ev.get("colo", "?"))
        out["loc"] = str(ev.get("loc", "?"))
        out["warp"] = str(ev.get("warp", "off"))
        out["vpn_or_warp_detected"] = bool(ev.get("vpn_or_warp_detected", False))
        out["colo_changed"] = bool(ev.get("colo_changed", False))
        out["ip_changed"] = bool(ev.get("ip_changed", False))
        if ev.get("ip_changed_across_restart") is not None:
            out["ip_changed_across_restart"] = bool(ev.get("ip_changed_across_restart"))
        if ev.get("colo_changed_across_restart") is not None:
            out["colo_changed_across_restart"] = bool(ev.get("colo_changed_across_restart"))
        if ev.get("prev_colo") is not None:
            out["prev_colo"] = str(ev["prev_colo"])
        if ev.get("cf_ts") is not None:
            out["cf_ts"] = _safe_float(ev.get("cf_ts"), 0.0)
        if ev.get("clock_offset_s") is not None:
            out["clock_offset_s"] = _safe_float(ev.get("clock_offset_s"), 0.0)
    elif etype == "cf_trace_error":
        out["error"] = str(ev.get("error", "unknown"))
    elif etype == "route_snapshot":
        out["reason"] = str(ev.get("reason", ""))
        out["hop2_ip"] = _mask_ip_maybe(ev.get("hop2_ip") or ev.get("bng_ip"), 2)
        out["hop3_ip"] = _mask_ip_maybe(ev.get("hop3_ip"), 2)
        if ev.get("bng_ip"):
            out["bng_ip"] = _mask_ip_maybe(ev.get("bng_ip"), 2)
        transits = ev.get("detected_transits")
        out["detected_transits"] = [str(c) for c in transits if c] if isinstance(transits, list) else []
        cleaned_traces: Dict[str, List[Dict[str, Any]]] = {}
        if isinstance(ev.get("traces"), dict):
            for tid, hops in ev["traces"].items():
                if not isinstance(hops, list):
                    continue
                cleaned_hops: List[Dict[str, Any]] = []
                for h in hops:
                    if not isinstance(h, dict):
                        continue
                    hop_num = _safe_int(h.get("hop"), 0)
                    raw_ip = str(h.get("ip", "*"))
                    hop_status = str(h.get("status", ""))
                    should_mask = (hop_num <= 3) or (
                        hop_status != "OK" and _in_prefixes16(raw_ip, participant_prefixes16)
                    )
                    if should_mask:
                        safe_ip = _mask_ip_maybe(raw_ip, 2) if raw_ip != "*" else "*"
                        safe_rdns = None
                    else:
                        safe_ip = raw_ip
                        safe_rdns = str(h["rdns"]) if h.get("rdns") else None
                    cleaned_hops.append(
                        {
                            "hop": hop_num,
                            "ip": safe_ip,
                            "status": hop_status,
                            "rtt_ms": _safe_float(h.get("rtt_ms"), None) if h.get("rtt_ms") is not None else None,
                            "rdns": safe_rdns,
                            "carrier": str(h["carrier"]) if h.get("carrier") else None,
                        }
                    )
                cleaned_traces[str(tid)] = cleaned_hops
        out["traces"] = cleaned_traces
    elif etype == "session_start":
        out["app_version"] = str(ev.get("app_version", ""))
        if ev.get("utc_offset_s") is not None:
            out["utc_offset_s"] = _safe_int(ev.get("utc_offset_s"), 3600)
        if ev.get("tz_name") is not None:
            out["tz_name"] = str(ev.get("tz_name", ""))
        p = ev.get("participant")
        if isinstance(p, dict):
            out["participant"] = {
                "wilaya": str(p.get("wilaya", "Unspecified")),
                "speed_tier": str(p.get("speed_tier", "Unspecified")),
                "ftth_plan": str(p.get("ftth_plan", "Unspecified")),
                "connection_type": str(p.get("connection_type", "Unspecified")),
            }
        out["privacy_mask_public_ip"] = True
        out["auto_gateway_ip"] = _mask_ip_maybe(ev.get("auto_gateway_ip"), 2)
        out["interval_seconds"] = _safe_float(ev.get("interval_seconds"), 1.0)
        out["timeout_ms"] = _safe_int(ev.get("timeout_ms"), 1000)
        out["payload_bytes"] = _safe_int(ev.get("payload_bytes"), 32)
        out["stagger_enabled"] = bool(ev.get("stagger_enabled", True))
        if isinstance(ev.get("targets"), list):
            safe_tgts = []
            for t in ev["targets"]:
                if not isinstance(t, dict):
                    continue
                tid = str(t.get("id", ""))
                t_ip = str(t.get("ip", ""))
                if tid == "home_ont" or (t_ip and t.get("layer") == "control"):
                    t_ip = _mask_ip_maybe(t_ip, 2) or ""
                safe_tgts.append(
                    {
                        "id": tid,
                        "ip": t_ip,
                        "layer": str(t.get("layer", "unknown")),
                        "is_router_hop": bool(t.get("is_router_hop", False)),
                    }
                )
            out["targets"] = safe_tgts
    elif etype == "session_stop":
        out["uptime_seconds"] = _safe_float(ev.get("uptime_seconds"), 0.0)
        out["write_errors"] = _safe_int(ev.get("write_errors"), 0)
        if isinstance(ev.get("summary"), dict):
            safe_sum: Dict[str, Any] = {}
            for tid, sv in ev["summary"].items():
                if isinstance(sv, dict):
                    safe_sum[str(tid)] = {
                        "sent": _safe_int(sv.get("sent"), 0),
                        "timeouts": _safe_int(sv.get("timeouts"), 0),
                        "remote_errors": _safe_int(sv.get("remote_errors"), 0),
                        "local_errors": _safe_int(sv.get("local_errors"), 0),
                        "loss_pct": _safe_float(sv.get("loss_pct"), 0.0),
                    }
            out["summary"] = safe_sum
    elif etype == "ttl_change":
        tid = str(ev.get("target_id", ""))
        t_ip = str(ev.get("ip", ""))
        if tid == "home_ont":
            t_ip = _mask_ip_maybe(t_ip, 2) or ""
        out["target_id"] = tid
        out["ip"] = t_ip
        out["old_ttl"] = _safe_int(ev.get("old_ttl"), -1)
        out["new_ttl"] = _safe_int(ev.get("new_ttl"), -1)
        if ev.get("across_restart") is not None:
            out["across_restart"] = bool(ev.get("across_restart"))
    elif etype == "sleep_or_clock_gap":
        out["wall_delta_s"] = _safe_float(ev.get("wall_delta_s"), 0.0)
        out["mono_delta_s"] = _safe_float(ev.get("mono_delta_s"), 0.0)
        out["drift_s"] = _safe_float(ev.get("drift_s"), 0.0)
    elif etype == "wan_blackout":
        out["kind"] = str(ev.get("kind", ""))
        out["duration_s"] = _safe_int(ev.get("duration_s"), 0)
        out["home_ont_ok"] = bool(ev.get("home_ont_ok", True))
        if ev.get("home_ont_ok_ratio") is not None:
            out["home_ont_ok_ratio"] = _safe_float(ev.get("home_ont_ok_ratio"), 1.0)
    return out


def _neutralize_csv_cell(val: str) -> str:
    """Prevent spreadsheet formula execution on exported string cells starting with =, +, -, @, tab, CR."""
    if not val:
        return val
    if val[0] in ("=", "+", "-", "@", "\t", "\r"):
        # Allow legitimate negative numeric literals (e.g. -1, -2.5) if ever present
        if val[0] == "-" and re.match(r"^-\d+(\.\d+)?$", val):
            return val
        return "'" + val
    return val


def sanitize_meta_files(
    meta_paths: List[Path],
    session_date_str: Optional[str] = None,
    participant_prefixes16: Optional[Set[str]] = None,
) -> str:
    """Sanitize meta JSONL events via strict allowlist, optionally sliced to 12:00 Day D -> 12:00 Day D+1."""
    s_date = _parse_date(session_date_str) if session_date_str else None
    d_str = s_date.strftime("%Y-%m-%d") if s_date else ""
    nd_str = (s_date + timedelta(days=1)).strftime("%Y-%m-%d") if s_date else ""
    prefixes16 = (
        set(participant_prefixes16)
        if participant_prefixes16 is not None
        else _extract_participant_prefixes16(meta_paths)
    )

    out_lines: List[str] = []
    for mp in meta_paths:
        if not mp.exists():
            continue
        with open(mp, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    ev = json.loads(raw)
                    if not isinstance(ev, dict):
                        continue
                    if s_date is not None:
                        parsed = _row_to_dz_day_and_sec(ev.get("epoch_ms"), str(ev.get("timestamp_local", "")))
                        if parsed is None:
                            continue
                        if _map_day_sec_to_session(parsed[0], parsed[1], d_str, nd_str, single_file_mode=False) is None:
                            continue
                    out_lines.append(
                        json.dumps(_sanitize_meta_record(ev, participant_prefixes16=prefixes16), ensure_ascii=False)
                    )
                except json.JSONDecodeError:
                    continue
    return "\n".join(out_lines) + ("\n" if out_lines else "")


def sanitize_and_slice_csv(
    csv_paths: List[Path],
    session_date_str: str,
    participant_prefixes16: Optional[Set[str]] = None,
) -> str:
    """Slice raw CSV rows strictly to 12:00 Day D -> 12:00 Day D+1 (UTC+01:00), mask home_ont and participant /16 reply IPs, and neutralize CSV formulas."""
    s_date = _parse_date(session_date_str) or date.today()
    d_str = s_date.strftime("%Y-%m-%d")
    nd_str = (s_date + timedelta(days=1)).strftime("%Y-%m-%d")
    if participant_prefixes16 is None:
        sibling_metas: List[Path] = []
        seen_dirs: Set[Path] = set()
        for cp in csv_paths:
            if cp.parent not in seen_dirs:
                seen_dirs.add(cp.parent)
                for ds in (d_str, nd_str):
                    mp = cp.parent / f"meta_{ds}.jsonl"
                    if mp.exists():
                        sibling_metas.append(mp)
        participant_prefixes16 = _extract_participant_prefixes16(sibling_metas) if sibling_metas else set()
    out_header = [
        "timestamp_local",
        "epoch_ms",
        "target_id",
        "ip",
        "status",
        "rtt_ms",
        "ttl",
        "reply_ip",
        "session_id",
        "mono_s",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(out_header)
    row_cnt = 0

    for cp in csv_paths:
        if not cp.exists():
            continue
        with open(cp, "r", encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                parsed = _row_to_dz_day_and_sec(row.get("epoch_ms"), str(row.get("timestamp_local", "")))
                if parsed is None:
                    continue
                if _map_day_sec_to_session(parsed[0], parsed[1], d_str, nd_str, single_file_mode=False) is None:
                    continue
                tid = (row.get("target_id") or "").strip()
                ip_val = (row.get("ip") or "").strip()
                rep_ip = (row.get("reply_ip") or "").strip()
                if tid == "home_ont":
                    if ip_val and is_public_ipv4(ip_val):
                        ip_val = mask_ipv4(ip_val, keep_octets=2)
                    if rep_ip and is_public_ipv4(rep_ip):
                        rep_ip = mask_ipv4(rep_ip, keep_octets=2)
                elif rep_ip and rep_ip != ip_val and _in_prefixes16(rep_ip, participant_prefixes16):
                    rep_ip = mask_ipv4(rep_ip, keep_octets=2)
                sid = (row.get("session_id") or "").strip()
                mono_s = (row.get("mono_s") or "").strip()
                extra = row.get(None)
                if not sid and isinstance(extra, list) and len(extra) >= 1:
                    sid = str(extra[0] or "").strip()
                if not mono_s and isinstance(extra, list) and len(extra) >= 2:
                    mono_s = str(extra[1] or "").strip()

                out_row = [
                    _neutralize_csv_cell(str(row.get("timestamp_local") or "").strip()),
                    _neutralize_csv_cell(str(row.get("epoch_ms") or "").strip()),
                    _neutralize_csv_cell(tid),
                    _neutralize_csv_cell(ip_val),
                    _neutralize_csv_cell(str(row.get("status") or "").strip()),
                    _neutralize_csv_cell(str(row.get("rtt_ms") or "").strip()),
                    _neutralize_csv_cell(str(row.get("ttl") or "").strip()),
                    _neutralize_csv_cell(rep_ip),
                    _neutralize_csv_cell(sid),
                    _neutralize_csv_cell(mono_s),
                ]
                writer.writerow(out_row)
                row_cnt += 1

    return buf.getvalue() if row_cnt > 0 else ""


def export_share_bundle(
    report: Dict[str, Any],
    exports_dir: Path,
) -> Tuple[Path, List[str]]:
    """Create a safe, session-sliced, non-HTML ZIP bundle (sliced CSV + allowlist-masked JSONL + summary JSON)."""
    exports_dir.mkdir(parents=True, exist_ok=True)
    raw_wilaya = str(report.get("participant", {}).get("wilaya", "DZ"))
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", raw_wilaya).strip("_") or "DZ"
    zip_path = exports_dir / f"ftth_share_{slug}_{report['session_date']}.zip"

    summary_obj = build_compact_summary_json(report)
    summary_text = json.dumps(summary_obj, indent=2, ensure_ascii=False)
    source_metas = report.get("source_metas", [])
    participant_prefixes16 = _extract_participant_prefixes16(source_metas)
    for ip_s in (report.get("masked_subnets") or []) + (report.get("hop2_ips") or []):
        p16 = _ipv4_prefix16(ip_s)
        if p16:
            participant_prefixes16.add(p16)

    sanitized_meta = sanitize_meta_files(
        source_metas,
        session_date_str=report["session_date"],
        participant_prefixes16=participant_prefixes16,
    )
    sliced_csv = sanitize_and_slice_csv(
        report.get("source_csvs", []),
        session_date_str=report["session_date"],
        participant_prefixes16=participant_prefixes16,
    )

    included: List[str] = []
    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        s_name = f"summary_{report['session_date']}.json"
        zf.writestr(s_name, summary_text.encode("utf-8"))
        included.append(s_name)
        if sanitized_meta:
            m_name = f"meta_{report['session_date']}_masked.jsonl"
            zf.writestr(m_name, sanitized_meta.encode("utf-8"))
            included.append(m_name)
        if sliced_csv:
            c_name = f"ping_{report['session_date']}_session.csv"
            zf.writestr(c_name, sliced_csv.encode("utf-8"))
            included.append(c_name)

    return zip_path, included


def resolve_ui_lang(cli_lang: str, app_dir: Path) -> str:
    """Resolve console UI language ('en' or 'fr') from CLI arg or app/.ui_lang."""
    cand = (cli_lang or "").strip().lower()
    if cand in ("en", "fr"):
        return cand
    lang_file = app_dir / ".ui_lang"
    if lang_file.exists():
        try:
            saved = lang_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
            if saved in ("en", "fr"):
                return saved
        except OSError:
            pass
    return "en"


CLI_TEXT: Dict[str, Dict[str, str]] = {
    "en": {
        "sum_hdr": "\n=== FTTH EVENING SESSION DESCRIPTIVE SUMMARY ({d} | 12:00 -> 12:00 UTC+01:00) ===",
        "sum_part": "Participant      : {w} | Speed={t} | Offer={pl} | Link={c}",
        "sum_span": "Session Span     : {s} -> {e} | Evening (18:30-23:30) Coverage: {cov:.1f}%",
        "sum_cf": "Cloudflare PoP   : {colos} | Subnets: {subs} (shifts={sh}, sleep_gaps={sg}, excluded_local={ex}s)",
        "col_target": "TARGET",
        "col_clean": "CLEAN",
        "col_base": "BASE",
        "col_peak": "PEAK MED/LOSS",
        "col_offp": "OFFP MED/LOSS",
        "col_entry": "ENTRY [TRANSITION WIN]",
        "col_exit": "EXIT [TRANSITION WIN]",
        "sum_spread": "End-to-End Spread: Entry={en} | EU-Final Exit={eu_ex} | All-E2E Exit={ex}  (router hops * excluded)",
        "sum_status": "Session Status   : {st}",
        "sum_html": "Local HTML Report: {p}\n",
        "err_notfound": "Log file not found: {p}",
        "err_nologs": "No ping_*.csv logs found yet in {d}. Choose [1] Start Peak-Hour Monitor first!",
        "err_nosamples": "No samples found for evening session {d}.",
        "exp_ready": "Privacy-Safe Share ZIP (IP & local hops masked, no HTML):",
        "exp_date": "  Session date : {d} (Evening 18:30-23:30 coverage: {cov:.1f}%)",
        "exp_prof": "  Profile      : Wilaya={w} | Speed={t} | Offer={pl} | Link={c}",
        "exp_sub": "  Masked net   : {s} (anonymous)",
        "exp_files": "  Files        : {f}",
        "exp_warn": "\n[!] Low evening coverage ({cov:.1f}%). For best results, let it run past 23:30 before sharing.",
        "exp_prompt": "\nCreate this ZIP now? [Y/n] : ",
        "exp_done": "\nShare ZIP created: {p} ({kb:.1f} KB)",
        "exp_inc": "Included ({n} files): {f}",
        "exp_cancel": "Export cancelled.",
        "err_browser": "Could not auto-open browser: {e}",
        "val_unset": "Not set",
        "st_left_cens": "(already degraded)",
        "st_right_cens": "(ongoing at end)",
    },
    "fr": {
        "sum_hdr": "\n=== RESUME DESCRIPTIF DE LA SESSION FTTH ({d} | 12:00 -> 12:00 UTC+01:00) ===",
        "sum_part": "Participant      : {w} | Debit={t} | Offre={pl} | Lien={c}",
        "sum_span": "Plage session    : {s} -> {e} | Couverture soiree (18:30-23:30) : {cov:.1f}%",
        "sum_cf": "PoP Cloudflare   : {colos} | Sous-reseaux : {subs} (changements={sh}, veille={sg}, local_exclu={ex}s)",
        "col_target": "CIBLE",
        "col_clean": "PROPRE",
        "col_base": "BASE",
        "col_peak": "PIC MED/PERTE",
        "col_offp": "HORS-P MED/PERTE",
        "col_entry": "ENTREE [PLAGE TRANSIT.]",
        "col_exit": "SORTIE [PLAGE TRANSIT.]",
        "sum_spread": "Ecart bout-en-bout : Entree={en} | Sortie EU={eu_ex} | Sortie Tot={ex}  (sauts routeur * exclus)",
        "sum_status": "Statut session     : {st}",
        "sum_html": "Rapport HTML local : {p}\n",
        "err_notfound": "Fichier journal introuvable : {p}",
        "err_nologs": "Aucun journal ping_*.csv trouve dans {d}. Choisissez d'abord [1] Demarrer la surveillance !",
        "err_nosamples": "Aucun echantillon trouve pour la session du {d}.",
        "exp_ready": "Archive ZIP securisee (IP et sauts locaux masques, sans HTML) :",
        "exp_date": "  Date session  : {d} (Couverture soiree 18:30-23:30 : {cov:.1f}%)",
        "exp_prof": "  Profil        : Wilaya={w} | Debit={t} | Offre={pl} | Lien={c}",
        "exp_sub": "  Reseau masque : {s} (anonyme)",
        "exp_files": "  Fichiers      : {f}",
        "exp_warn": "\n[!] Couverture soiree faible ({cov:.1f}%). Laissez tourner jusqu'a 23:30+ avant de partager.",
        "exp_prompt": "\nCreer cette archive ZIP maintenant ? [O/n] : ",
        "exp_done": "\nArchive ZIP creee : {p} ({kb:.1f} Ko)",
        "exp_inc": "Contenu ({n} fichiers) : {f}",
        "exp_cancel": "Exportation annulee.",
        "err_browser": "Impossible d'ouvrir le navigateur automatiquement : {e}",
        "val_unset": "Non defini",
        "st_left_cens": "(deja degrade)",
        "st_right_cens": "(en cours)",
    },
}


def enable_windows_ansi() -> bool:
    """Enable ANSI VT100 escape sequences on Windows 10/11 consoles."""
    if not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        pass
    return bool(os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM"))


def print_terminal_summary(
    report: Dict[str, Any],
    html_path: Path,
    lang: str = "en",
    use_ansi: bool = False,
) -> None:
    tr = CLI_TEXT.get(lang, CLI_TEXT["en"])
    RST = "\x1b[0m" if use_ansi else ""
    BOLD = "\x1b[1m" if use_ansi else ""
    DIM = "\x1b[90m" if use_ansi else ""
    CYAN = "\x1b[96m" if use_ansi else ""
    GREEN = "\x1b[92m" if use_ansi else ""
    YELLOW = "\x1b[93m" if use_ansi else ""
    RED = "\x1b[91m" if use_ansi else ""

    part = report.get("participant", {})
    def _dp(k: str) -> str:
        v = part.get(k, "Unspecified")
        return tr["val_unset"] if v == "Unspecified" else v

    print(f"{BOLD}{CYAN}{tr['sum_hdr'].format(d=report['session_date'])}{RST}")
    print(
        tr["sum_part"].format(
            w=_dp("wilaya"),
            t=_dp("speed_tier"),
            pl=_dp("ftth_plan"),
            c=_dp("connection_type"),
        )
    )
    print(
        tr["sum_span"].format(
            s=session_sec_to_hms(report["start_sec"]),
            e=session_sec_to_hms(report["end_sec"]),
            cov=report["evening_coverage_pct"],
        )
    )
    print(
        tr["sum_cf"].format(
            colos=", ".join(report["colos_seen"]) if report["colos_seen"] else "N/A",
            subs=", ".join(report.get("masked_subnets", [])) or "N/A",
            sh=len(report["colo_shifts"]),
            sg=len(report["sleep_gaps"]),
            ex=report["excluded_local_secs"],
        )
    )
    print(f"{DIM}{'-' * 116}{RST}")
    print(
        f"{BOLD}{tr['col_target']:<17} {tr['col_clean']:>7} {tr['col_base']:>7} {tr['col_peak']:>15} "
        f"{tr['col_offp']:>16} {tr['col_entry']:>25} {tr['col_exit']:>25}{RST}"
    )
    print(f"{DIM}{'-' * 116}{RST}")
    for tid in report["ordered_ids"]:
        tr_item = report["targets"][tid]
        base = f"{tr_item['baseline_ms']:.1f}ms" if tr_item["baseline_ms"] is not None else "--"
        pk_rtt = tr_item.get("peak_med_ms") if tr_item.get("peak_med_ms") is not None else tr_item["peak_avg_ms"]
        op_rtt = tr_item.get("offpeak_med_ms") if tr_item.get("offpeak_med_ms") is not None else tr_item["offpeak_avg_ms"]
        pk_loss = tr_item["peak_loss_pct"]
        pk = (
            f"{pk_rtt:.1f}ms/{pk_loss:.1f}%"
            if pk_rtt is not None and pk_loss is not None
            else "--"
        )
        c_pk = (RED if pk_loss >= 3.0 else (YELLOW if pk_loss >= 1.0 else GREEN)) if pk_loss is not None else DIM
        op = (
            f"{op_rtt:.1f}ms/{tr_item['offpeak_loss_pct']:.1f}%"
            if op_rtt is not None and tr_item["offpeak_loss_pct"] is not None
            else "--"
        )
        pe = tr_item["transitions"].get("primary_entry")
        px = tr_item["transitions"].get("primary_exit")
        e_st = tr_item["transitions"].get("entry_status", "NONE")
        x_st = tr_item["transitions"].get("exit_status", "NONE")
        if pe:
            e_str = f"{pe['est_hms']}[{pe['win_lo_hms'][-5:]}..{pe['win_hi_hms'][-5:]}]"
        elif e_st == "LEFT_CENSORED":
            e_str = tr["st_left_cens"]
        else:
            e_str = "--"
        if px:
            x_str = f"{px['est_hms']}[{px['win_lo_hms'][-5:]}..{px['win_hi_hms'][-5:]}]"
        elif x_st == "RIGHT_CENSORED":
            x_str = tr["st_right_cens"]
        else:
            x_str = "--"
        tag = f"{tid}{'*' if tr_item['is_router_hop'] else ''}"
        print(f"{tag:<17} {tr_item['sent']:>7} {base:>7} {c_pk}{pk:>15}{RST} {op:>16} {e_str:>25} {x_str:>25}")
    print(f"{DIM}{'-' * 116}{RST}")
    def _fmt_sp(v: Any) -> str:
        return f"{v}s" if v is not None else "--"

    print(
        tr["sum_spread"].format(
            en=_fmt_sp(report["sync"]["e2e_entry_spread_s"]),
            eu_ex=_fmt_sp(report["sync"].get("eu_final_exit_spread_s")),
            ex=_fmt_sp(report["sync"]["e2e_exit_spread_s"]),
        )
    )
    print(f"{CYAN}{tr['sum_status'].format(st=report['sync']['status_code'])}{RST}")
    print(f"{GREEN}{tr['sum_html'].format(p=html_path)}{RST}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze FTTH evening ping sessions and generate interactive HTML report")
    parser.add_argument("--config", default="config.json", help="Path to config.json")
    parser.add_argument("--date", default="", help="Evening session start date YYYY-MM-DD (default: latest session)")
    parser.add_argument("--file", default="", help="Explicit single CSV file path to analyze")
    parser.add_argument("--out", default="", help="Optional output HTML path")
    parser.add_argument("--open", action="store_true", help="Open HTML report in default browser")
    parser.add_argument("--export-share", action="store_true", help="Export safe non-HTML ZIP bundle for Telegram")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompt on --export-share")
    parser.add_argument("--open-folder", action="store_true", help="Open exports folder in Explorer after export")
    parser.add_argument("--lang", choices=("en", "fr"), default="", help="Console language (en or fr)")
    args = parser.parse_args()

    app_dir = _APP_DIR
    root_dir = _ROOT_DIR
    ui_lang = resolve_ui_lang(args.lang, app_dir)
    tr = CLI_TEXT.get(ui_lang, CLI_TEXT["en"])
    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = app_dir / config_path
    cfg = load_config(config_path)

    logs_cfg = Path(cfg.get("logs_dir", "logs"))
    logs_dir = logs_cfg if logs_cfg.is_absolute() else (root_dir / logs_cfg)
    reports_cfg = Path(cfg.get("reports_dir", "reports"))
    reports_dir = reports_cfg if reports_cfg.is_absolute() else (root_dir / reports_cfg)
    exports_cfg = Path(cfg.get("exports_dir", "exports"))
    exports_dir = exports_cfg if exports_cfg.is_absolute() else (root_dir / exports_cfg)
    reports_dir.mkdir(parents=True, exist_ok=True)

    explicit_csv: Optional[Path] = None
    if args.file:
        explicit_csv = Path(args.file)
        if not explicit_csv.exists():
            print(tr["err_notfound"].format(p=explicit_csv), file=sys.stderr)
            return 1
        session_date_str = explicit_csv.stem.replace("ping_", "")
        search_logs_dir = explicit_csv.parent
    elif args.date:
        session_date_str = args.date.strip()
        search_logs_dir = logs_dir
    else:
        sessions = discover_sessions(logs_dir)
        if not sessions:
            print(tr["err_nologs"].format(d=logs_dir), file=sys.stderr)
            return 1
        session_date_str = sessions[-1]
        search_logs_dir = logs_dir

    report = analyze_session(search_logs_dir, session_date_str, cfg, explicit_csv=explicit_csv)
    if not report["ordered_ids"]:
        print(tr["err_nosamples"].format(d=session_date_str), file=sys.stderr)
        return 1

    multiday = collect_multiday_summary(search_logs_dir, cfg, cached_report=report)

    html_path = Path(args.out) if args.out else (reports_dir / f"report_session_{report['session_date']}.html")
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_content = build_html_report(report, multiday)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    use_ansi = enable_windows_ansi()
    RST = "\x1b[0m" if use_ansi else ""
    BOLD = "\x1b[1m" if use_ansi else ""
    DIM = "\x1b[90m" if use_ansi else ""
    CYAN = "\x1b[96m" if use_ansi else ""
    GREEN = "\x1b[92m" if use_ansi else ""
    YELLOW = "\x1b[93m" if use_ansi else ""

    print_terminal_summary(report, html_path, lang=ui_lang, use_ansi=use_ansi)

    if args.export_share:
        cov = report["evening_coverage_pct"]
        part = report.get("participant", {})
        files_list = (
            f"summary_{report['session_date']}.json, meta_{report['session_date']}_masked.jsonl, "
            f"ping_{report['session_date']}_session.csv"
        )
        def _dp_exp(k: str) -> str:
            v = part.get(k, "Unspecified")
            return tr["val_unset"] if v == "Unspecified" else v
        print(f"{BOLD}{CYAN}{tr['exp_ready']}{RST}")
        print(tr["exp_date"].format(d=report["session_date"], cov=cov))
        print(
            tr["exp_prof"].format(
                w=_dp_exp("wilaya"),
                t=_dp_exp("speed_tier"),
                pl=_dp_exp("ftth_plan"),
                c=_dp_exp("connection_type"),
            )
        )
        print(tr["exp_sub"].format(s=", ".join(report.get("masked_subnets", [])) or "N/A"))
        print(f"{DIM}{tr['exp_files'].format(f=files_list)}{RST}")
        if cov < 80.0:
            print(f"{YELLOW}{tr['exp_warn'].format(cov=cov)}{RST}")
        proceed = True
        if not args.yes and sys.stdin.isatty():
            ans = input(tr["exp_prompt"]).strip().lower()
            proceed = ans in ("", "y", "yes", "o", "oui")
        if proceed:
            zip_path, included = export_share_bundle(report, exports_dir)
            size_kb = zip_path.stat().st_size / 1024.0
            print(f"{GREEN}{tr['exp_done'].format(p=zip_path, kb=size_kb)}{RST}")
            print(f"{DIM}{tr['exp_inc'].format(n=len(included), f=', '.join(included))}{RST}")
            if args.open_folder and os.name == "nt":
                try:
                    subprocess.Popen(["explorer", "/select,", str(zip_path)])
                except OSError:
                    pass
        else:
            print(f"{YELLOW}{tr['exp_cancel']}{RST}")

    if args.open and os.name == "nt":
        try:
            os.startfile(str(html_path))  # type: ignore[attr-defined]
        except OSError as exc:
            print(tr["err_browser"].format(e=exc), file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
