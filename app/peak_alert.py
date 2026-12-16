"""Adaptive FTTH Peak-Hour Sound Alert Engine (Beta, Wilaya-Independent).

Self-calibrating multi-target EU congestion detector + pure-RAM Bluetooth-safe
WinMM WAV chime synthesizer (zero external dependencies, zero window-focus hacks).

Works across all 69 Algerian wilayas without hardcoded baseline RTTs:
- Seeds per-target clean off-peak baselines from recent logs/ping_*.csv (10th percentile
  of clean minutes) when available.
- Continuously learns/refines clean off-peak baselines live from stable 30s windows.
- Detects congestion even on cold-start mid-peak using wilaya-independent EU packet loss
  and RTT spread (P90 - P10), gated by the local LAN (home_ont) sanity guard.
"""

from __future__ import annotations

import argparse
import array
import collections
import csv
import ctypes
from ctypes import wintypes
import math
import statistics
import struct
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

LEGACY_TARGET_MAP: Dict[str, str] = {
    "eu_mad_spain": "eu_madrid",
    "eu_fra_decix": "eu_frankfurt",
    "eu_ams_cogent": "eu_amsterdam",
}

DEFAULT_EU_TARGETS: Tuple[str, ...] = (
    "eu_madrid",
    "eu_ovh_france",
    "eu_frankfurt",
    "eu_amsterdam",
    "eu_hetzner_de",
)

# ---------- Bluetooth-Safe Pure-RAM WinMM Audio Synthesizer ----------
_WAVE_CACHE: Dict[str, ctypes.Array] = {}
_AUDIO_LOCK = threading.Lock()


def _tones_for(kind: str) -> List[Tuple[int, int]]:
    if kind == "peak_start":
        # Distinct descending double-tone alert (Peak Entered)
        return [
            (880, 140), (0, 35), (620, 220),
            (0, 160),
            (880, 140), (0, 35), (560, 260),
        ]
    # Bright ascending 3-note fanfare x2 (Peak Ended / Clear to Play)
    return [
        (900, 115), (0, 25), (1200, 115), (0, 25), (1600, 210),
        (0, 180),
        (900, 115), (0, 25), (1200, 115), (0, 25), (1600, 280),
    ]


def _build_ram_wav(
    tones: List[Tuple[int, int]],
    warmup_ms: int = 450,
    volume_pct: int = 85,
) -> ctypes.Array:
    """Synthesize a 44.1 kHz 16-bit mono WAV in RAM with 19.5 kHz Bluetooth A2DP warmup."""
    sample_rate = 44100
    samples = array.array("h")
    pi2 = 2.0 * math.pi

    if warmup_ms > 0:
        warmup_samples = int(sample_rate * (warmup_ms / 1000.0))
        inc_warm = pi2 * 19500.0 / sample_rate
        samples.extend(int(math.sin(i * inc_warm) * 1800) for i in range(warmup_samples))

    amp = int(12500 * max(0.05, min(1.0, float(volume_pct) / 100.0)))
    fade_samples = int(sample_rate * 0.006)  # 6 ms soft ramp to avoid clicks

    for freq, dur_ms in tones:
        n_samples = int(sample_rate * (dur_ms / 1000.0))
        if freq <= 0:
            samples.extend([0] * n_samples)
        else:
            inc = pi2 * float(freq) / sample_rate
            f_len = min(fade_samples, n_samples // 3)
            for i in range(n_samples):
                env = 1.0
                if f_len > 0:
                    if i < f_len:
                        env = i / f_len
                    elif i >= n_samples - f_len:
                        env = (n_samples - 1 - i) / f_len
                samples.append(int(math.sin(i * inc) * amp * env))

    raw_data = samples.tobytes()
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + len(raw_data),
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        sample_rate,
        sample_rate * 2,
        2,
        16,
        b"data",
        len(raw_data),
    )
    full_wav = header + raw_data
    return ctypes.create_string_buffer(full_wav, len(full_wav))


def play_bt_chime(
    kind: str,
    volume_pct: int = 85,
    async_play: bool = True,
) -> None:
    """Play a Bluetooth-warmed chime for 'peak_start' or 'peak_end'."""
    tones = _tones_for(kind)

    def _worker() -> None:
        cache_key = f"{kind}_{volume_pct}"
        with _AUDIO_LOCK:
            try:
                if cache_key not in _WAVE_CACHE:
                    _WAVE_CACHE[cache_key] = _build_ram_wav(tones, warmup_ms=450, volume_pct=volume_pct)
                wav_buf = _WAVE_CACHE[cache_key]
                winmm = ctypes.windll.winmm
                winmm.PlaySoundW.argtypes = [ctypes.c_void_p, wintypes.HMODULE, wintypes.DWORD]
                winmm.PlaySoundW.restype = wintypes.BOOL
                # SND_SYNC (0x0) | SND_NODEFAULT (0x2) | SND_MEMORY (0x4) = 0x0006
                if winmm.PlaySoundW(ctypes.byref(wav_buf), None, 0x0006):
                    return
            except Exception:
                pass
            try:
                for freq, dur in tones:
                    if freq > 0:
                        ctypes.windll.kernel32.Beep(freq, dur)
                    else:
                        time.sleep(dur / 1000.0)
            except Exception:
                pass

    if async_play:
        threading.Thread(target=_worker, name=f"peak-alert-{kind}", daemon=True).start()
    else:
        _worker()


def prewarm_audio(volume_pct: int = 85) -> None:
    for kind in ("peak_start", "peak_end"):
        cache_key = f"{kind}_{volume_pct}"
        if cache_key not in _WAVE_CACHE:
            try:
                _WAVE_CACHE[cache_key] = _build_ram_wav(_tones_for(kind), warmup_ms=450, volume_pct=volume_pct)
            except Exception:
                pass


# ---------- Wilaya-Independent Self-Calibrating Peak Detector ----------
def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(idx))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class AdaptivePeakDetector:
    """Thread-safe, self-calibrating multi-target EU peak/off-peak state machine."""

    def __init__(
        self,
        eu_targets: Optional[Iterable[str]] = None,
        window_s: int = 30,
        confirm_enter_s: int = 15,
        confirm_exit_s: int = 25,
        deg_delta_ms: float = 12.0,
        severe_delta_ms: float = 24.0,
        clean_delta_ms: float = 7.0,
        jitter_deg_ms: float = 18.0,
        jitter_clean_ms: float = 12.0,
    ) -> None:
        self.eu_targets = set(eu_targets) if eu_targets else set(DEFAULT_EU_TARGETS)
        self.window_s = max(20, int(window_s))
        self.confirm_enter_s = max(10, int(confirm_enter_s))
        self.confirm_exit_s = max(10, int(confirm_exit_s))
        self.deg_delta_ms = float(deg_delta_ms)
        self.severe_delta_ms = float(severe_delta_ms)
        self.clean_delta_ms = float(clean_delta_ms)
        self.jitter_deg_ms = float(jitter_deg_ms)
        self.jitter_clean_ms = float(jitter_clean_ms)

        self._lock = threading.Lock()
        self.samples: Dict[str, Deque[Tuple[float, str, Optional[float]]]] = collections.defaultdict(collections.deque)
        self.baselines: Dict[str, float] = {}
        self.state: str = "INIT"  # INIT -> OFF_PEAK <-> PEAK
        self.enter_streak_start: Optional[float] = None
        self.exit_streak_start: Optional[float] = None
        self.last_eval_epoch: float = 0.0
        self.last_snapshot: Dict[str, Any] = {"state": "INIT", "calibrated": 0}

    def seed_from_logs(self, logs_dir: Path, max_files: int = 2, max_bytes_per_file: int = 4 * 1024 * 1024) -> int:
        """Seed per-target clean off-peak baselines (P10 of clean minutes) from recent CSV logs."""
        if not logs_dir.exists():
            return 0
        files = sorted(logs_dir.glob("ping_*.csv"))[-max_files:]
        if not files:
            return 0

        # Bucket samples by (target_id, minute_bucket) -> [rtts], total, timeouts
        minute_rtts: Dict[Tuple[str, int], List[float]] = collections.defaultdict(list)
        minute_tot: Dict[Tuple[str, int], int] = collections.defaultdict(int)
        minute_to: Dict[Tuple[str, int], int] = collections.defaultdict(int)

        for csv_path in files:
            try:
                size = csv_path.stat().st_size
                with open(csv_path, "rb") as f:
                    header_line = f.readline().decode("utf-8", errors="replace").strip()
                    headers = [h.strip() for h in header_line.split(",")]
                    if "target_id" not in headers or "epoch_ms" not in headers:
                        continue
                    if size > max_bytes_per_file:
                        f.seek(size - max_bytes_per_file)
                        f.readline()  # discard partial line
                    text = f.read().decode("utf-8", errors="replace")
            except OSError:
                continue

            for row in csv.DictReader(text.splitlines(), fieldnames=headers):
                tid_raw = (row.get("target_id") or "").strip()
                tid = LEGACY_TARGET_MAP.get(tid_raw, tid_raw)
                if tid not in self.eu_targets:
                    continue
                st = (row.get("status") or "").strip()
                if st not in ("OK", "TIMEOUT"):
                    continue
                try:
                    ep_s = int((row.get("epoch_ms") or "").strip()) // 1000
                except ValueError:
                    continue
                key = (tid, ep_s // 60)
                minute_tot[key] += 1
                if st == "TIMEOUT":
                    minute_to[key] += 1
                else:
                    rtt_raw = (row.get("rtt_ms") or "").strip()
                    if rtt_raw:
                        try:
                            minute_rtts[key].append(float(rtt_raw))
                        except ValueError:
                            pass

        clean_medians_by_tid: Dict[str, List[float]] = collections.defaultdict(list)
        for (tid, m_idx), tot in minute_tot.items():
            if tot < 20:
                continue
            loss_pct = 100.0 * minute_to[(tid, m_idx)] / tot
            rtts = minute_rtts[(tid, m_idx)]
            if loss_pct <= 1.0 and len(rtts) >= 20:
                rtts.sort()
                spread = _percentile(rtts, 90.0) - _percentile(rtts, 10.0)
                if spread <= self.jitter_clean_ms:
                    clean_medians_by_tid[tid].append(_percentile(rtts, 50.0))

        seeded = 0
        with self._lock:
            for tid, meds in clean_medians_by_tid.items():
                if len(meds) >= 3:
                    meds.sort()
                    base = round(_percentile(meds, 10.0), 1)
                    if tid not in self.baselines or base < self.baselines[tid]:
                        self.baselines[tid] = base
                    seeded += 1
            self.last_snapshot["calibrated"] = len(self.baselines)
        return seeded

    def ingest(self, epoch_s: float, target_id: str, status: str, rtt_ms: Optional[float]) -> None:
        tid = LEGACY_TARGET_MAP.get(target_id, target_id)
        if tid not in self.eu_targets and tid != "home_ont":
            return
        if status not in ("OK", "TIMEOUT"):
            return
        with self._lock:
            dq = self.samples[tid]
            dq.append((epoch_s, status, rtt_ms))
            cutoff = epoch_s - self.window_s
            while dq and dq[0][0] < cutoff:
                dq.popleft()

    def _prune_unlocked(self, now_s: float) -> None:
        cutoff = now_s - self.window_s
        for dq in self.samples.values():
            while dq and dq[0][0] < cutoff:
                dq.popleft()

    def evaluate(self, now_s: float, silent_init: bool = False) -> Optional[str]:
        """Evaluate current rolling window at epoch now_s. Returns 'PEAK_START', 'PEAK_END', or None."""
        with self._lock:
            if now_s - self.last_eval_epoch < 0.9:
                return None
            self.last_eval_epoch = now_s
            self._prune_unlocked(now_s)

            # 1. LAN Sanity Guard (home_ont)
            ont_dq = self.samples.get("home_ont")
            ont_loss = 0.0
            if ont_dq and len(ont_dq) >= 10:
                ont_to = sum(1 for _, st, _ in ont_dq if st == "TIMEOUT")
                ont_loss = 100.0 * ont_to / len(ont_dq)
            lan_clean = ont_loss < 3.0

            # 2. Evaluate active EU final hosts
            min_probes = max(12, self.window_s // 2)
            active_eu = 0
            degraded_eu = 0
            clean_eu = 0
            severe_rtt_eu = 0
            jitter_deg_eu = 0
            total_eu_probes = 0
            total_eu_to = 0
            per_target_summary: Dict[str, Tuple[Optional[float], float, str]] = {}

            for tid in sorted(self.eu_targets):
                dq = self.samples.get(tid)
                if not dq or len(dq) < min_probes:
                    continue
                active_eu += 1
                n = len(dq)
                n_to = sum(1 for _, st, _ in dq if st == "TIMEOUT")
                rtts = sorted(r for _, st, r in dq if st == "OK" and r is not None)
                med = _percentile(rtts, 50.0) if rtts else None
                spread = (_percentile(rtts, 90.0) - _percentile(rtts, 10.0)) if len(rtts) >= 8 else None
                loss_pct = 100.0 * n_to / n
                total_eu_probes += n
                total_eu_to += n_to

                # Live adaptive baseline learning (only from genuinely clean, low-jitter windows)
                if (
                    med is not None
                    and loss_pct <= 1.0
                    and (spread is None or spread <= self.jitter_clean_ms)
                ):
                    prev_b = self.baselines.get(tid)
                    if prev_b is None or med < prev_b:
                        self.baselines[tid] = round(med, 1)

                base_ms = self.baselines.get(tid)
                is_loss_deg = (n_to >= 2 and loss_pct >= 3.5)
                is_jitter_deg = (spread is not None and spread >= self.jitter_deg_ms)
                is_rtt_deg = (base_ms is not None and med is not None and med >= (base_ms + self.deg_delta_ms))
                is_severe = (base_ms is not None and med is not None and med >= (base_ms + self.severe_delta_ms))

                if is_severe:
                    severe_rtt_eu += 1
                if is_jitter_deg:
                    jitter_deg_eu += 1

                is_deg = is_loss_deg or is_rtt_deg or is_jitter_deg
                is_cln = (
                    loss_pct <= 1.0
                    and med is not None
                    and (spread is None or spread <= self.jitter_clean_ms)
                    and (base_ms is None or med <= (base_ms + self.clean_delta_ms))
                )

                if is_deg:
                    degraded_eu += 1
                    tag = "DEG"
                elif is_cln:
                    clean_eu += 1
                    tag = "CLN"
                else:
                    tag = "MID"
                per_target_summary[tid] = (med, loss_pct, tag)

            combined_eu_loss = (100.0 * total_eu_to / total_eu_probes) if total_eu_probes > 0 else 0.0
            need_deg = 2 if active_eu >= 2 else 1
            need_clean = max(1, active_eu - 1) if active_eu >= 3 else active_eu

            peak_cond = (
                lan_clean
                and active_eu >= 1
                and (degraded_eu >= need_deg)
                and (combined_eu_loss >= 1.5 or severe_rtt_eu >= 2 or jitter_deg_eu >= 2)
            )
            clean_cond = (
                lan_clean
                and active_eu >= 1
                and (clean_eu >= need_clean)
                and (combined_eu_loss <= 1.0)
                and (degraded_eu == 0)
            )

            self.last_snapshot = {
                "state": self.state,
                "lan_clean": lan_clean,
                "ont_loss": ont_loss,
                "active_eu": active_eu,
                "degraded_eu": degraded_eu,
                "clean_eu": clean_eu,
                "combined_eu_loss": combined_eu_loss,
                "calibrated": len(self.baselines),
                "baselines": dict(self.baselines),
                "targets": per_target_summary,
                "enter_age": (now_s - self.enter_streak_start) if self.enter_streak_start is not None else 0.0,
                "exit_age": (now_s - self.exit_streak_start) if self.exit_streak_start is not None else 0.0,
            }

            if active_eu == 0:
                return None

            # Silent cold-start initialization (never fires bogus startup chime)
            if self.state == "INIT":
                if silent_init or total_eu_probes >= (active_eu * min_probes):
                    self.state = "PEAK" if peak_cond else "OFF_PEAK"
                    self.last_snapshot["state"] = self.state
                return None

            if self.state == "OFF_PEAK":
                self.exit_streak_start = None
                if peak_cond:
                    if self.enter_streak_start is None:
                        self.enter_streak_start = now_s
                    elif (now_s - self.enter_streak_start) >= self.confirm_enter_s:
                        self.state = "PEAK"
                        self.enter_streak_start = None
                        self.last_snapshot["state"] = self.state
                        return "PEAK_START"
                else:
                    self.enter_streak_start = None

            elif self.state == "PEAK":
                self.enter_streak_start = None
                if clean_cond:
                    if self.exit_streak_start is None:
                        self.exit_streak_start = now_s
                    elif (now_s - self.exit_streak_start) >= self.confirm_exit_s:
                        self.state = "OFF_PEAK"
                        self.exit_streak_start = None
                        self.last_snapshot["state"] = self.state
                        return "PEAK_END"
                else:
                    self.exit_streak_start = None

            return None

    def status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self.last_snapshot)


def replay_csv(
    csv_path: Path,
    window_s: int = 30,
    confirm_enter_s: int = 15,
    confirm_exit_s: int = 25,
) -> Tuple[List[Tuple[str, str, Dict[str, Any]]], Dict[str, float]]:
    """Dry-run replay a CSV file through AdaptivePeakDetector (zero hardcoded baselines)."""
    det = AdaptivePeakDetector(
        window_s=window_s,
        confirm_enter_s=confirm_enter_s,
        confirm_exit_s=confirm_exit_s,
    )
    events: List[Tuple[str, str, Dict[str, Any]]] = []
    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            tid = (row.get("target_id") or "").strip()
            st = (row.get("status") or "").strip()
            ep_raw = (row.get("epoch_ms") or "").strip()
            if not tid or not st or not ep_raw:
                continue
            try:
                ep_s = int(ep_raw) / 1000.0
            except ValueError:
                continue
            rtt_ms: Optional[float] = None
            rtt_raw = (row.get("rtt_ms") or "").strip()
            if st == "OK" and rtt_raw:
                try:
                    rtt_ms = float(rtt_raw)
                except ValueError:
                    rtt_ms = None
            det.ingest(ep_s, tid, st, rtt_ms)
            ev = det.evaluate(ep_s, silent_init=False)
            if ev:
                ts_str = datetime.fromtimestamp(ep_s).strftime("%Y-%m-%d %H:%M:%S")
                events.append((ts_str, ev, det.status_snapshot()))
    return events, dict(det.baselines)


def main() -> int:
    parser = argparse.ArgumentParser(description="FTTH-DZ Adaptive Peak Sound Alert (Beta)")
    parser.add_argument("--test-start", action="store_true", help="Play Peak-Start chime now")
    parser.add_argument("--test-end", action="store_true", help="Play Peak-End chime now")
    parser.add_argument("--volume", type=int, default=85, help="Audio volume 10-100 (default: 85)")
    parser.add_argument("--replay", default="", help="Dry-run replay a ping_*.csv file")
    parser.add_argument("--lang", choices=("en", "fr"), default="en", help="Console language")
    args = parser.parse_args()

    if args.test_start:
        msg = "Playing Peak-START alert sound..." if args.lang == "en" else "Test du son DEBUT DE PIC..."
        print(msg)
        play_bt_chime("peak_start", volume_pct=args.volume, async_play=False)
        return 0

    if args.test_end:
        msg = "Playing Peak-END (clear) fanfare..." if args.lang == "en" else "Test du son FIN DE PIC (retour normal)..."
        print(msg)
        play_bt_chime("peak_end", volume_pct=args.volume, async_play=False)
        return 0

    if args.replay:
        csv_p = Path(args.replay)
        events, baselines = replay_csv(csv_p)
        print(f"Replay {csv_p.name} (self-calibrated baselines: {baselines}):")
        print(f"Total transitions: {len(events)}")
        for ts, ev, snap in events:
            print(
                f"  [{ts}] {ev:<10} | active_eu={snap['active_eu']} deg={snap['degraded_eu']} "
                f"clean={snap['clean_eu']} eu_loss={snap['combined_eu_loss']:.2f}%"
            )
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
