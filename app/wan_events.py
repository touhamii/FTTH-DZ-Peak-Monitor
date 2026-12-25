"""Shared pure WAN blackout / outage, host-stall, and corridor-aware dead-target detector.

Single source of truth used identically by ping_monitor.py, peak_alert.py, and analyze_logs.py:
- All-WAN blackout: >= 3 contiguous seconds where >= 4 active non-control, non-router-hop
  targets (including domestic references when active) fail 100% simultaneously while home_ont
  is mostly OK (>= 70% OK during the run) and no OS/CPU host stall overlaps.
- Adjacent blackouts separated by <= 5s are merged into one event (absorbs redial flaps).
- Strict duration cap:
    * duration_s <= 45s -> WAN_RECONNECT (short all-WAN blackout, excluded from congestion loss)
    * duration_s >  45s -> WAN_OUTAGE    (real availability outage, shown prominently in red)
  duration_s is strictly the core first-to-last blackout span (excluding recovery extension).
- Per-target recovery extension: masks 1s before onset and extends after global recovery until
  each target's first OK reply, capped at 5s (catches staggered recovery stragglers cleanly).
- Corridor-aware interval dead-target detection: a target at 100% loss for >= 10 minutes is
  excluded ONLY for that dead interval AND ONLY when corridor siblings are alive; if every
  member of a multi-member corridor is down simultaneously, emit CORRIDOR_UNREACHABLE instead
  and retain all members in stats.
"""

from __future__ import annotations

import collections
import threading
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------- Unified Threshold Constants (Shared Across All 3 Callers) ----------
MIN_BLACKOUT_S = 3           # >= 3 contiguous seconds of 0% OK across active WAN targets
RECONNECT_CAP_S = 45         # <= 45s = short WAN_RECONNECT; > 45s = WAN_OUTAGE (never hidden)
MERGE_GAP_S = 5              # Merge adjacent blackouts separated by <= 5s (redial flaps)
MAX_RECOVERY_EXT_S = 5       # Per-target recovery extension cap after global blackout ends
MIN_ACTIVE_WAN_TARGETS = 4   # Require >= 4 non-control, non-router-hop targets probed per second
HOME_ONT_OK_MIN_RATIO = 0.70 # Event is WAN only if home_ont is >= 70% OK during the core run
HOST_STALL_GAP_S = 1.5       # mono_s gap > 1.5s across targets = local OS/scheduler stall
DEAD_TARGET_MIN_S = 600      # 10 consecutive minutes at 100% loss
PEERS_ALIVE_MIN_RATIO = 0.75 # >= 75% of EU peers must be alive to classify dead target / corridor
INTL_OUTAGE_MIN_S = 10       # >= 10s domestic OK while 100% of EU finals fail = INTL_OUTAGE

DEFAULT_CORRIDOR_MAP: Dict[str, str] = {
    "eu_madrid": "es_madrid",
    "cs2_madrid": "es_madrid",
    "eu_ovh_france": "fr_paris",
    "cs2_paris": "fr_paris",
    "eu_frankfurt": "de_frankfurt",
    "eu_hetzner_de": "de_frankfurt",
    "cs2_frankfurt": "de_frankfurt",
    "eu_amsterdam": "nl_amsterdam",
    "cs2_amsterdam": "nl_amsterdam",
    "cs2_london": "uk_london",
}


def get_corridor_map(cfg_map: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, str]:
    """Build target_id -> corridor mapping from config with safe fallback defaults."""
    out = dict(DEFAULT_CORRIDOR_MAP)
    if cfg_map:
        for tid, tcfg in cfg_map.items():
            if isinstance(tcfg, dict) and tcfg.get("corridor"):
                out[tid] = str(tcfg["corridor"])
    return out


def detect_host_stalls(
    per_target_mono: Dict[str, Tuple[Sequence[int], Sequence[Optional[float]]]],
    gap_threshold_s: float = HOST_STALL_GAP_S,
) -> Set[int]:
    """Return session seconds overlapping a local OS/CPU scheduler stall (mono_s delta > 1.5s across >= 3 targets)."""
    stall_votes: Dict[int, int] = collections.Counter()
    for secs, monos in per_target_mono.values():
        prev_m: Optional[float] = None
        prev_s: Optional[int] = None
        for s, m in zip(secs, monos):
            if m is not None and prev_m is not None and prev_s is not None:
                dm = m - prev_m
                ds = s - prev_s
                # Genuine scheduler stall: monotonic gap > 1.5s (and not a clean multi-second restart/sleep > 60s)
                if gap_threshold_s < dm <= 60.0 and 0 < ds <= 60:
                    for x in range(prev_s, s + 1):
                        stall_votes[x] += 1
            prev_m = m
            prev_s = s
    return {s for s, cnt in stall_votes.items() if cnt >= 3}


def detect_dead_target_intervals(
    per_target_sec_ok: Dict[str, Dict[int, bool]],
    eu_target_ids: Sequence[str],
    corridor_map: Optional[Dict[str, str]] = None,
    min_dead_s: int = DEAD_TARGET_MIN_S,
    exclude_secs: Optional[Set[int]] = None,
) -> Tuple[Dict[str, List[Tuple[int, int]]], List[Dict[str, Any]]]:
    """Detect interval-based dead targets (with live corridor siblings) vs whole-corridor outages.

    Returns:
      - dead_intervals: {target_id: [(start_sec, end_sec), ...]} to exclude ONLY over dead spans
      - corridor_outages: [{"corridor", "targets", "start_sec", "end_sec", "duration_s"}, ...]
        which are KEPT in stats and flagged prominently so corridor outages are never laundered.
    """
    cmap = corridor_map or DEFAULT_CORRIDOR_MAP
    excl = exclude_secs or set()
    eu_ids = [t for t in eu_target_ids if t in per_target_sec_ok]
    if len(eu_ids) < 3:
        return {}, []

    # 1. Find raw continuous 100%-loss spans (>= min_dead_s) per EU target (ignoring excluded blackout/gap secs)
    raw_dead: Dict[str, List[Tuple[int, int]]] = {}
    for tid in eu_ids:
        sec_map = per_target_sec_ok[tid]
        sorted_secs = sorted(s for s in sec_map.keys() if s not in excl)
        if not sorted_secs:
            continue
        spans: List[Tuple[int, int]] = []
        run_start: Optional[int] = None
        run_last: Optional[int] = None
        fail_count = 0
        for s in sorted_secs:
            if not sec_map[s]:
                if run_start is None:
                    run_start = s
                    run_last = s
                    fail_count = 1
                elif run_last is not None and (s - run_last) <= 60:
                    run_last = s
                    fail_count += 1
                else:
                    if run_last is not None and (run_last - run_start + 1) >= min_dead_s and fail_count >= (min_dead_s // 2):
                        spans.append((run_start, run_last))
                    run_start = s
                    run_last = s
                    fail_count = 1
            else:
                if run_start is not None and run_last is not None:
                    if (run_last - run_start + 1) >= min_dead_s and fail_count >= (min_dead_s // 2):
                        spans.append((run_start, run_last))
                run_start = None
                run_last = None
                fail_count = 0
        if run_start is not None and run_last is not None:
            if (run_last - run_start + 1) >= min_dead_s and fail_count >= (min_dead_s // 2):
                spans.append((run_start, run_last))
        if spans:
            raw_dead[tid] = spans

    if not raw_dead:
        return {}, []

    # Group active EU targets by corridor
    by_corridor: Dict[str, List[str]] = collections.defaultdict(list)
    for tid in eu_ids:
        by_corridor[cmap.get(tid, tid)].append(tid)

    def _alive_ratio(tid: str, s0: int, s1: int) -> Tuple[float, int]:
        sm = per_target_sec_ok.get(tid, {})
        tot = 0
        ok = 0
        for s in range(s0, s1 + 1):
            if s in excl:
                continue
            v = sm.get(s)
            if v is not None:
                tot += 1
                if v:
                    ok += 1
        return ((ok / tot) if tot > 0 else 0.0), tot

    dead_intervals: Dict[str, List[Tuple[int, int]]] = collections.defaultdict(list)
    corridor_outage_keys: Set[Tuple[str, int, int]] = set()
    corridor_outages: List[Dict[str, Any]] = []

    for tid, spans in raw_dead.items():
        corr = cmap.get(tid, tid)
        siblings = [sib for sib in by_corridor[corr] if sib != tid]
        other_eu = [o for o in eu_ids if o not in by_corridor[corr]]

        for s0, s1 in spans:
            # Check peer health outside this corridor
            alive_other = 0
            probed_other = 0
            for o in other_eu:
                ratio, cnt = _alive_ratio(o, s0, s1)
                if cnt >= max(30, (s1 - s0) // 10):
                    probed_other += 1
                    if ratio >= 0.50:
                        alive_other += 1
            peers_healthy = (probed_other >= 2) and ((alive_other / probed_other) >= PEERS_ALIVE_MIN_RATIO)

            if siblings:
                # Multi-member corridor: target is dead ONLY if >= 1 sibling is alive!
                sib_alive = False
                sib_probed = 0
                for sib in siblings:
                    ratio, cnt = _alive_ratio(sib, s0, s1)
                    if cnt >= max(30, (s1 - s0) // 10):
                        sib_probed += 1
                        if ratio >= 0.50:
                            sib_alive = True
                if sib_alive and peers_healthy:
                    dead_intervals[tid].append((s0, s1))
                elif sib_probed > 0 and (not sib_alive) and peers_healthy:
                    # Whole corridor down while rest of EU is healthy -> CORRIDOR_UNREACHABLE (never launder!)
                    ckey = (corr, s0 // 60, s1 // 60)
                    if ckey not in corridor_outage_keys:
                        corridor_outage_keys.add(ckey)
                        corridor_outages.append({
                            "corridor": corr,
                            "targets": sorted(by_corridor[corr]),
                            "start_sec": s0,
                            "end_sec": s1,
                            "duration_s": s1 - s0 + 1,
                        })
            else:
                # Single-member corridor (e.g., cs2_london): mark dead only when >= 75% of peers are healthy
                if peers_healthy:
                    dead_intervals[tid].append((s0, s1))

    corridor_outages.sort(key=lambda x: (x["start_sec"], x["corridor"]))
    return dict(dead_intervals), corridor_outages


def detect_wan_blackouts(
    per_target_sec_ok: Dict[str, Dict[int, bool]],
    wan_target_ids: Sequence[str],
    home_ont_sec_ok: Optional[Dict[int, bool]] = None,
    domestic_ids: Sequence[str] = ("cf_domestic", "at_domestic"),
    host_stall_secs: Optional[Set[int]] = None,
    route_or_ip_change_secs: Optional[Iterable[int]] = None,
    dead_intervals: Optional[Dict[str, List[Tuple[int, int]]]] = None,
) -> Dict[str, Any]:
    """Detect all-WAN blackouts (<= 45s WAN_RECONNECT vs > 45s WAN_OUTAGE) with home_ont & host-stall guards.

    Returns a structured dict:
      - events: list of WAN_RECONNECT / WAN_OUTAGE dicts
      - reconnect_events / outage_events: filtered views
      - local_outage_events: events where home_ont failed (classified as dirty_local, NOT WAN)
      - host_stall_events: events overlapping OS/CPU host stalls (excluded from WAN categories)
      - core_reconnect_secs / core_outage_secs: global core blackout second sets
      - per_target_reconnect_secs / per_target_outage_secs: per-target masked seconds (includes
        1s pre-onset and per-target recovery extension until first OK, capped at 5s)
      - intl_outage_events: domestic OK while 100% EU finals failed >= 10s
    """
    wan_ids = [t for t in wan_target_ids if t in per_target_sec_ok]
    dom_ids = [t for t in domestic_ids if t in per_target_sec_ok]
    stalls = host_stall_secs or set()
    chg_secs = sorted(set(route_or_ip_change_secs or ()))
    dead_map = dead_intervals or {}

    def _is_dead_at(tid: str, s: int) -> bool:
        for d0, d1 in dead_map.get(tid, ()):
            if d0 <= s <= d1:
                return True
        return False

    # Collect all seconds observed across WAN targets
    all_secs: Set[int] = set()
    for tid in wan_ids:
        all_secs.update(per_target_sec_ok[tid].keys())
    if not all_secs:
        return {
            "events": [],
            "reconnect_events": [],
            "outage_events": [],
            "local_outage_events": [],
            "host_stall_events": [],
            "core_reconnect_secs": set(),
            "core_outage_secs": set(),
            "per_target_reconnect_secs": {},
            "per_target_outage_secs": {},
            "intl_outage_events": [],
        }

    sorted_secs = sorted(all_secs)
    blackout_secs: List[int] = []
    eu_only_ids = [t for t in wan_ids if t not in dom_ids]
    intl_down_secs: List[int] = []

    for s in sorted_secs:
        probed = 0
        ok_cnt = 0
        dom_probed = 0
        dom_ok = 0
        eu_probed = 0
        eu_ok = 0
        for tid in wan_ids:
            if _is_dead_at(tid, s):
                continue
            val = per_target_sec_ok[tid].get(s)
            if val is None:
                continue
            probed += 1
            if val:
                ok_cnt += 1
            if tid in dom_ids:
                dom_probed += 1
                if val:
                    dom_ok += 1
            else:
                eu_probed += 1
                if val:
                    eu_ok += 1

        if probed >= MIN_ACTIVE_WAN_TARGETS and ok_cnt == 0:
            # Require domestic targets (if probed in this second) to also have failed
            if dom_probed == 0 or dom_ok == 0:
                blackout_secs.append(s)
        elif dom_probed >= 1 and dom_ok >= 1 and eu_probed >= 3 and eu_ok == 0:
            intl_down_secs.append(s)

    # Group contiguous blackout seconds into raw runs >= MIN_BLACKOUT_S
    raw_runs: List[Tuple[int, int]] = []
    if blackout_secs:
        r0 = blackout_secs[0]
        r1 = blackout_secs[0]
        for s in blackout_secs[1:]:
            if s == r1 + 1:
                r1 = s
            else:
                if (r1 - r0 + 1) >= MIN_BLACKOUT_S:
                    raw_runs.append((r0, r1))
                r0 = r1 = s
        if (r1 - r0 + 1) >= MIN_BLACKOUT_S:
            raw_runs.append((r0, r1))

    # Merge adjacent runs separated by <= MERGE_GAP_S (handles PPPoE redial flaps)
    merged_runs: List[Tuple[int, int]] = []
    for r0, r1 in raw_runs:
        if merged_runs and (r0 - merged_runs[-1][1] - 1) <= MERGE_GAP_S:
            merged_runs[-1] = (merged_runs[-1][0], r1)
        else:
            merged_runs.append((r0, r1))

    events: List[Dict[str, Any]] = []
    reconnect_events: List[Dict[str, Any]] = []
    outage_events: List[Dict[str, Any]] = []
    local_outage_events: List[Dict[str, Any]] = []
    host_stall_events: List[Dict[str, Any]] = []
    core_reconnect_secs: Set[int] = set()
    core_outage_secs: Set[int] = set()
    per_target_reconnect_secs: Dict[str, Set[int]] = collections.defaultdict(set)
    per_target_outage_secs: Dict[str, Set[int]] = collections.defaultdict(set)

    for s0, s1 in merged_runs:
        duration_s = s1 - s0 + 1  # Strictly core blackout span (excluding recovery extension)

        # Guard 1: Host stall overlap -> NOT a WAN event
        if any(s in stalls for s in range(s0 - 1, s1 + 2)):
            host_stall_events.append({
                "kind": "HOST_STALL",
                "start_sec": s0,
                "end_sec": s1,
                "duration_s": duration_s,
            })
            continue

        # Guard 2: home_ont check (Must-Fix #3: WAN event ONLY if home_ont is mostly OK!)
        home_ok_ratio: Optional[float] = None
        if home_ont_sec_ok is not None:
            ont_tot = 0
            ont_ok = 0
            for s in range(s0, s1 + 1):
                v = home_ont_sec_ok.get(s)
                if v is not None:
                    ont_tot += 1
                    if v:
                        ont_ok += 1
            if ont_tot > 0:
                home_ok_ratio = ont_ok / ont_tot
                if home_ok_ratio < HOME_ONT_OK_MIN_RATIO:
                    local_outage_events.append({
                        "kind": "LOCAL_OUTAGE",
                        "start_sec": s0,
                        "end_sec": s1,
                        "duration_s": duration_s,
                        "home_ont_ok_ratio": round(home_ok_ratio, 3),
                    })
                    continue

        # Guard 3: IP/route change corroboration within 60s of recovery
        ip_or_route_changed = any((s0 - 2) <= c <= (s1 + 60) for c in chg_secs)
        kind = "WAN_RECONNECT" if duration_s <= RECONNECT_CAP_S else "WAN_OUTAGE"
        if kind == "WAN_RECONNECT":
            suffix = "IP/route changed" if ip_or_route_changed else "same IP"
            label = f"All-WAN blackout, local link OK ({duration_s}s, {suffix})"
        else:
            label = f"WAN outage, local link OK ({duration_s}s)"

        ev = {
            "kind": kind,
            "start_sec": s0,
            "end_sec": s1,
            "duration_s": duration_s,
            "home_ont_ok": True if home_ok_ratio is None else (home_ok_ratio >= HOME_ONT_OK_MIN_RATIO),
            "home_ont_ok_ratio": round(home_ok_ratio, 3) if home_ok_ratio is not None else None,
            "ip_or_route_changed": ip_or_route_changed,
            "label": label,
        }
        events.append(ev)
        core_set = core_reconnect_secs if kind == "WAN_RECONNECT" else core_outage_secs
        per_t_map = per_target_reconnect_secs if kind == "WAN_RECONNECT" else per_target_outage_secs
        if kind == "WAN_RECONNECT":
            reconnect_events.append(ev)
        else:
            outage_events.append(ev)

        for s in range(s0, s1 + 1):
            core_set.add(s)

        # Per-target recovery extension: 1s pre-onset + core + post-recovery until first OK (capped at 5s)
        for tid in per_target_sec_ok.keys():
            t_map = per_target_sec_ok[tid]
            per_t_map[tid].add(s0 - 1)
            for s in range(s0, s1 + 1):
                per_t_map[tid].add(s)
            for ext in range(1, MAX_RECOVERY_EXT_S + 1):
                es = s1 + ext
                val = t_map.get(es)
                if val is True:
                    break
                if val is False:
                    per_t_map[tid].add(es)

    # International outage events (domestic OK while 100% EU finals down >= INTL_OUTAGE_MIN_S)
    intl_outage_events: List[Dict[str, Any]] = []
    if intl_down_secs:
        i0 = intl_down_secs[0]
        i1 = intl_down_secs[0]
        for s in intl_down_secs[1:]:
            if s == i1 + 1:
                i1 = s
            else:
                if (i1 - i0 + 1) >= INTL_OUTAGE_MIN_S:
                    intl_outage_events.append({
                        "kind": "INTL_OUTAGE",
                        "start_sec": i0,
                        "end_sec": i1,
                        "duration_s": i1 - i0 + 1,
                    })
                i0 = i1 = s
        if (i1 - i0 + 1) >= INTL_OUTAGE_MIN_S:
            intl_outage_events.append({
                "kind": "INTL_OUTAGE",
                "start_sec": i0,
                "end_sec": i1,
                "duration_s": i1 - i0 + 1,
            })

    return {
        "events": events,
        "reconnect_events": reconnect_events,
        "outage_events": outage_events,
        "local_outage_events": local_outage_events,
        "host_stall_events": host_stall_events,
        "core_reconnect_secs": core_reconnect_secs,
        "core_outage_secs": core_outage_secs,
        "per_target_reconnect_secs": dict(per_target_reconnect_secs),
        "per_target_outage_secs": dict(per_target_outage_secs),
        "intl_outage_events": intl_outage_events,
    }


class LiveWanTracker:
    """Thread-safe 1 Hz live WAN blackout/outage, host-stall, and corridor-aware dead-target tracker.

    Uses the exact same unified thresholds as analyze_logs.py (MIN_BLACKOUT_S=3,
    RECONNECT_CAP_S=45, MERGE_GAP_S=5, MAX_RECOVERY_EXT_S=5, DEAD_TARGET_MIN_S=600).
    Never mutates TargetState raw counters; exposes clean exclusion masks instead.
    """

    def __init__(
        self,
        wan_target_ids: Sequence[str],
        eu_target_ids: Sequence[str],
        domestic_ids: Sequence[str] = ("cf_domestic", "at_domestic"),
        corridor_map: Optional[Dict[str, str]] = None,
        history_secs: int = 900,
    ) -> None:
        self._lock = threading.Lock()
        self.wan_ids: Set[str] = set(wan_target_ids)
        self.eu_ids: List[str] = list(eu_target_ids)
        self.dom_ids: Set[str] = set(domestic_ids)
        self.corridor_map: Dict[str, str] = dict(corridor_map or DEFAULT_CORRIDOR_MAP)
        self._history_secs = max(180, int(history_secs))

        # Per-second maps keyed by int(epoch_s): sec -> {tid: is_ok}
        self._sec_data: Dict[int, Dict[str, bool]] = {}
        self._ont_data: Dict[int, bool] = {}
        self._last_mono_by_tid: Dict[str, float] = {}
        self._stall_secs: Set[int] = set()

        # Continuous fail streak start epoch_s per EU target (for live DeadTargetGuard)
        self._eu_fail_start: Dict[str, Optional[int]] = {t: None for t in self.eu_ids}
        self._eu_fail_count: Dict[str, int] = {t: 0 for t in self.eu_ids}
        self._dead_targets: Set[str] = set()
        self._unreachable_corridors: Set[str] = set()

        # Live blackout state machine
        self._active_blackout_start: Optional[int] = None
        self._active_blackout_last: Optional[int] = None
        self._last_closed_event: Optional[Dict[str, Any]] = None
        self._pending_recovery_events: Deque[Dict[str, Any]] = collections.deque()

        # Cumulative masked seconds per target (for clean TOT LOSS and 60s LOSS without counter mutation)
        self._masked_reconnect_secs: Dict[str, Set[int]] = collections.defaultdict(set)
        self._masked_outage_secs: Dict[str, Set[int]] = collections.defaultdict(set)
        self._short_blackout_count: int = 0
        self._short_blackout_total_s: int = 0
        self._wan_outage_count: int = 0
        self._wan_outage_total_s: int = 0

        # Active international outage tracking (domestic OK, 100% EU fail >= 10s)
        self._intl_down_start: Optional[int] = None
        self._intl_outage_active: bool = False
        self._last_eval_sec: int = 0

    def ingest(self, target_id: str, epoch_s: float, is_ok: bool, mono_s: Optional[float] = None) -> Optional[Dict[str, Any]]:
        """Record one probe outcome. Returns a completed WAN event dict when a blackout closes."""
        sec = int(epoch_s)
        completed_ev: Optional[Dict[str, Any]] = None
        with self._lock:
            # Host-stall check (mono_s delta > 1.5s across targets)
            if mono_s is not None:
                prev_m = self._last_mono_by_tid.get(target_id)
                if prev_m is not None and HOST_STALL_GAP_S < (mono_s - prev_m) <= 60.0:
                    self._stall_secs.add(sec)
                self._last_mono_by_tid[target_id] = mono_s

            if target_id == "home_ont":
                self._ont_data[sec] = is_ok
            elif target_id in self.wan_ids:
                bucket = self._sec_data.setdefault(sec, {})
                bucket[target_id] = is_ok

            # Update per-EU fail streak for live dead-target guard
            if target_id in self._eu_fail_start:
                if is_ok:
                    self._eu_fail_start[target_id] = None
                    self._eu_fail_count[target_id] = 0
                else:
                    if self._eu_fail_start[target_id] is None:
                        self._eu_fail_start[target_id] = sec
                        self._eu_fail_count[target_id] = 1
                    else:
                        self._eu_fail_count[target_id] += 1

            # Evaluate completed second (sec - 1) once per second so staggered probes are all in
            eval_sec = sec - 1
            if eval_sec > self._last_eval_sec:
                for es in range(max(eval_sec - 5, self._last_eval_sec + 1), eval_sec + 1):
                    ev = self._evaluate_second_unlocked(es)
                    if ev is not None:
                        completed_ev = ev
                self._last_eval_sec = eval_sec
                self._update_dead_targets_unlocked(eval_sec)
                self._prune_unlocked(eval_sec)

            # Per-target recovery extension: if a short blackout ended <= 5s ago, mask straggler failures
            if (
                not is_ok
                and target_id in self.wan_ids
                and self._last_closed_event is not None
                and self._last_closed_event["kind"] == "WAN_RECONNECT"
            ):
                end_s = self._last_closed_event["end_sec"]
                if 1 <= (sec - end_s) <= MAX_RECOVERY_EXT_S:
                    # Only extend if this target has NOT yet replied OK since end_s
                    has_ok_since = any(
                        self._sec_data.get(x, {}).get(target_id) is True
                        for x in range(end_s + 1, sec)
                    )
                    if not has_ok_since:
                        self._masked_reconnect_secs[target_id].add(sec)

        return completed_ev

    def _evaluate_second_unlocked(self, s: int) -> Optional[Dict[str, Any]]:
        bucket = self._sec_data.get(s)
        if not bucket:
            return None
        probed = 0
        ok_cnt = 0
        dom_probed = 0
        dom_ok = 0
        eu_probed = 0
        eu_ok = 0
        for tid, ok in bucket.items():
            if tid in self._dead_targets:
                continue
            probed += 1
            if ok:
                ok_cnt += 1
            if tid in self.dom_ids:
                dom_probed += 1
                if ok:
                    dom_ok += 1
            else:
                eu_probed += 1
                if ok:
                    eu_ok += 1

        # Track international outage (>= 1 domestic OK while 100% EU down >= 10s; immune to single flaky domestic host)
        if dom_probed >= 1 and dom_ok >= 1 and eu_probed >= 3 and eu_ok == 0:
            if self._intl_down_start is None:
                self._intl_down_start = s
            self._intl_outage_active = (s - self._intl_down_start + 1) >= INTL_OUTAGE_MIN_S
        else:
            self._intl_down_start = None
            self._intl_outage_active = False

        is_all_wan_down = (
            probed >= MIN_ACTIVE_WAN_TARGETS
            and ok_cnt == 0
            and (dom_probed == 0 or dom_ok == 0)
        )

        if is_all_wan_down:
            if self._active_blackout_start is None:
                self._active_blackout_start = s
            self._active_blackout_last = s
            return None

        # WAN has at least 1 OK reply: check if an active blackout should close (after > MERGE_GAP_S or immediately once >= 2 OK)
        if self._active_blackout_start is not None and self._active_blackout_last is not None:
            gap_since = s - self._active_blackout_last
            if ok_cnt >= 2 or gap_since > MERGE_GAP_S:
                return self._close_blackout_unlocked(self._active_blackout_start, self._active_blackout_last)
        return None

    def _close_blackout_unlocked(self, s0: int, s1: int) -> Optional[Dict[str, Any]]:
        self._active_blackout_start = None
        self._active_blackout_last = None
        dur = s1 - s0 + 1
        if dur < MIN_BLACKOUT_S:
            return None

        # Exclude host stalls
        if any(x in self._stall_secs for x in range(s0 - 1, s1 + 2)):
            return None

        # Must-Fix #3: home_ont must be mostly OK (>= 70%)
        ont_vals = [self._ont_data[x] for x in range(s0, s1 + 1) if x in self._ont_data]
        if ont_vals:
            ont_ratio = sum(1 for v in ont_vals if v) / len(ont_vals)
            if ont_ratio < HOME_ONT_OK_MIN_RATIO:
                return None
        else:
            ont_ratio = 1.0

        # Merge with previous closed event if gap <= MERGE_GAP_S
        if (
            self._last_closed_event is not None
            and (s0 - self._last_closed_event["end_sec"] - 1) <= MERGE_GAP_S
        ):
            prev = self._last_closed_event
            s0 = prev["start_sec"]
            dur = s1 - s0 + 1
            # Undo previous summary counts before re-classifying merged span
            if prev["kind"] == "WAN_RECONNECT":
                self._short_blackout_count = max(0, self._short_blackout_count - 1)
                self._short_blackout_total_s = max(0, self._short_blackout_total_s - prev["duration_s"])
            else:
                self._wan_outage_count = max(0, self._wan_outage_count - 1)
                self._wan_outage_total_s = max(0, self._wan_outage_total_s - prev["duration_s"])

        kind = "WAN_RECONNECT" if dur <= RECONNECT_CAP_S else "WAN_OUTAGE"
        if kind == "WAN_RECONNECT":
            self._short_blackout_count += 1
            self._short_blackout_total_s += dur
            mask_map = self._masked_reconnect_secs
        else:
            self._wan_outage_count += 1
            self._wan_outage_total_s += dur
            mask_map = self._masked_outage_secs

        # Apply pre-onset (-1s) and core seconds to exclusion mask (never mutating raw TargetState counters!)
        for tid in self.wan_ids:
            mask_map[tid].add(s0 - 1)
            for x in range(s0, s1 + 1):
                mask_map[tid].add(x)

        ev = {
            "kind": kind,
            "start_sec": s0,
            "end_sec": s1,
            "duration_s": dur,
            "home_ont_ok": True,
            "home_ont_ok_ratio": round(ont_ratio, 3),
        }
        self._last_closed_event = ev
        return ev

    def _update_dead_targets_unlocked(self, now_sec: int) -> None:
        by_corr: Dict[str, List[str]] = collections.defaultdict(list)
        for tid in self.eu_ids:
            by_corr[self.corridor_map.get(tid, tid)].append(tid)

        # Which EU targets currently have a >= 10 min uninterrupted fail streak?
        cand_dead = {
            tid
            for tid in self.eu_ids
            if self._eu_fail_start.get(tid) is not None
            and (now_sec - int(self._eu_fail_start[tid])) >= DEAD_TARGET_MIN_S
            and self._eu_fail_count.get(tid, 0) >= (DEAD_TARGET_MIN_S // 2)
        }
        if not cand_dead:
            self._dead_targets.clear()
            self._unreachable_corridors.clear()
            return

        new_dead: Set[str] = set()
        new_unreach_corr: Set[str] = set()
        for tid in cand_dead:
            corr = self.corridor_map.get(tid, tid)
            siblings = [s for s in by_corr[corr] if s != tid]
            other_eu = [o for o in self.eu_ids if o not in by_corr[corr]]
            alive_other = sum(1 for o in other_eu if self._eu_fail_start.get(o) is None)
            peers_healthy = len(other_eu) >= 2 and (alive_other / len(other_eu)) >= PEERS_ALIVE_MIN_RATIO

            if siblings:
                sib_alive = any(self._eu_fail_start.get(sib) is None for sib in siblings)
                if sib_alive and peers_healthy:
                    new_dead.add(tid)
                elif (not sib_alive) and peers_healthy:
                    new_unreach_corr.add(corr)
            else:
                if peers_healthy:
                    new_dead.add(tid)

        self._dead_targets = new_dead
        self._unreachable_corridors = new_unreach_corr

    def _prune_unlocked(self, now_sec: int) -> None:
        cutoff = now_sec - self._history_secs
        stale = [k for k in self._sec_data.keys() if k < cutoff]
        for k in stale:
            del self._sec_data[k]
        stale_ont = [k for k in self._ont_data.keys() if k < cutoff]
        for k in stale_ont:
            del self._ont_data[k]
        self._stall_secs = {x for x in self._stall_secs if x >= cutoff}

    def get_masked_secs(self, target_id: str) -> Set[int]:
        """Return all masked short-reconnect seconds (plus active blackout seconds if <= 45s) for clean loss views."""
        with self._lock:
            out = set(self._masked_reconnect_secs.get(target_id, ()))
            if self._active_blackout_start is not None and self._active_blackout_last is not None:
                dur = self._active_blackout_last - self._active_blackout_start + 1
                if MIN_BLACKOUT_S <= dur <= RECONNECT_CAP_S:
                    out.add(self._active_blackout_start - 1)
                    out.update(range(self._active_blackout_start, self._active_blackout_last + 2))
            return out

    def get_dead_targets(self) -> Set[str]:
        with self._lock:
            return set(self._dead_targets)

    def get_unreachable_corridors(self) -> Set[str]:
        with self._lock:
            return set(self._unreachable_corridors)

    def status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            active_state = "OK"
            active_dur = 0
            if self._active_blackout_start is not None and self._active_blackout_last is not None:
                dur = self._active_blackout_last - self._active_blackout_start + 1
                if dur >= MIN_BLACKOUT_S:
                    active_dur = dur
                    active_state = "WAN_RECONNECT" if dur <= RECONNECT_CAP_S else "WAN_OUTAGE"
            elif self._intl_outage_active:
                active_state = "INTL_OUTAGE"
            return {
                "active_state": active_state,
                "active_duration_s": active_dur,
                "short_blackout_count": self._short_blackout_count,
                "short_blackout_total_s": self._short_blackout_total_s,
                "wan_outage_count": self._wan_outage_count,
                "wan_outage_total_s": self._wan_outage_total_s,
                "dead_targets": sorted(self._dead_targets),
                "unreachable_corridors": sorted(self._unreachable_corridors),
                "intl_outage_active": self._intl_outage_active,
            }
