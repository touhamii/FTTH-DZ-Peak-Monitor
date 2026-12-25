"""Comprehensive stdlib-only automated regression & adversarial test suite for FTTH-DZ Peak Monitor."""

from __future__ import annotations

import collections
import csv
import io
import json
import math
import random
import sys
import tempfile
import threading
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import analyze_logs as al  # noqa: E402
import icmp_win32  # noqa: E402
import peak_alert as pa  # noqa: E402
import ping_monitor as pm  # noqa: E402
import wan_events as we  # noqa: E402

ALGERIA_TZ = timezone(timedelta(hours=1))


def _make_epoch_ms(day: int, h: int, m: int, s: int = 0) -> int:
    return int(datetime(2026, 12, day, h, m, s, tzinfo=ALGERIA_TZ).timestamp() * 1000)


class TestWilayasAndNormalization(unittest.TestCase):
    def test_69_official_wilayas_and_arabic_indic_digits(self) -> None:
        self.assertEqual(len(pm.WILAYAS_DZ), 69)
        for idx in range(1, 70):
            code = f"{idx:02d}"
            self.assertIn(code, pm.WILAYAS_DZ, f"Missing wilaya code {code}")

        # Verify Law 26-06 / Presidential Decree 26-206 new wilayas (59-69)
        self.assertEqual(pm.sanitize_wilaya("59"), "59-Aflou")
        self.assertEqual(pm.sanitize_wilaya("65"), "65-Ain Ouessara")
        self.assertEqual(pm.sanitize_wilaya("Ain Oussera"), "65-Ain Ouessara")
        self.assertEqual(pm.sanitize_wilaya("66"), "66-Messaad")
        self.assertEqual(pm.sanitize_wilaya("69"), "69-El Abiodh Sidi Cheikh")

        # Arabic-Indic & Extended Arabic-Indic digits
        self.assertEqual(pm.sanitize_wilaya("٦٦"), "66-Messaad")
        self.assertEqual(pm.sanitize_wilaya("٠٦"), "06-Bejaia")
        self.assertEqual(pm.sanitize_wilaya("۱۶"), "16-Alger")
        self.assertEqual(pm.sanitize_speed_tier("٦٠٠M"), "600M")
        self.assertEqual(pm.sanitize_connection_type("١"), "Ethernet")
        self.assertEqual(pm.sanitize_connection_type("٢"), "Wi-Fi")

        # Reject out-of-range & free-text PII
        self.assertEqual(pm.sanitize_wilaya("70"), "Unspecified")
        self.assertEqual(pm.sanitize_wilaya("00"), "Unspecified")
        self.assertEqual(pm.sanitize_wilaya("Mohamed Rue Didouche"), "Unspecified")


class TestStatisticalCalibrationAndRobustness(unittest.TestCase):
    def test_ar1_null_false_positive_control(self) -> None:
        """AR(1) stationary nulls (phi=0.90, 0.97, 0.995) must NOT trigger spurious transitions."""
        for phi in (0.90, 0.97, 0.995):
            rng = random.Random(int(phi * 10000))
            n = 3600
            secs = list(range(25000, 25000 + n))
            x = 0.0
            sigma = math.sqrt(max(1e-4, 1.0 - phi * phi)) * 8.0
            rtts = []
            for _ in range(n):
                x = phi * x + rng.gauss(0.0, sigma)
                rtts.append(int(round(max(10.0, 45.0 + x) * 10.0)))
            tr = al.estimate_transition(
                secs, rtts, set(), approx_sec=25000 + n // 2, direction="exit", baseline_ms=45.0
            )
            self.assertIsNone(tr, f"False positive transition on AR(1) null phi={phi}: {tr}")

    def test_gilbert_elliott_bursty_loss_null_rejection(self) -> None:
        """Stationary Gilbert-Elliott bursty loss null must NOT trigger a transition."""
        rng = random.Random(2026)
        n = 3600
        secs = list(range(25000, 25000 + n))
        rtts = []
        in_burst = False
        for _ in range(n):
            if in_burst:
                in_burst = rng.random() > 0.08  # mean burst length ~12.5s
            else:
                in_burst = rng.random() < 0.008
            lost = (rng.random() < 0.65) if in_burst else (rng.random() < 0.005)
            rtts.append(al.RTT_TIMEOUT if lost else 220)
        tr = al.estimate_transition(
            secs, rtts, set(), approx_sec=25000 + n // 2, direction="exit", baseline_ms=22.0
        )
        self.assertIsNone(tr, f"False positive on Gilbert-Elliott bursty null: {tr}")

    def test_step_vs_ramp_and_nonzero_floor(self) -> None:
        """Sharp step produces rtt_step with >= max(15s, |clock_offset|) floor; 20-min ramp produces full span."""
        rng = random.Random(7)
        # 1. Sharp RTT step at s = 39600 (23:00:00)
        secs = list(range(37800, 41400))
        rtts = [
            int(round((70.0 if s < 39600 else 35.0) + rng.gauss(0, 1.5)) * 10)
            for s in secs
        ]
        step_tr = al.estimate_transition(
            secs, rtts, set(), approx_sec=39600, direction="exit", baseline_ms=35.0, clock_offset_floor_s=25
        )
        self.assertIsNotNone(step_tr)
        self.assertEqual(step_tr["model_shape"], "rtt_step")
        self.assertLessEqual(abs(step_tr["est_sec"] - 39600), 30)
        self.assertGreaterEqual(step_tr["win_width_s"], 50)  # >= 2 * 25s floor

        # 2. Long 20-minute linear RTT ramp (38400 -> 39600 = 1200s)
        secs_r = list(range(37200, 41400))
        rtts_r = []
        for s in secs_r:
            if s <= 38400:
                mu = 85.0
            elif s >= 39600:
                mu = 35.0
            else:
                frac = (s - 38400) / 1200.0
                mu = 85.0 - 50.0 * frac
            rtts_r.append(int(round((mu + rng.gauss(0, 1.5)) * 10)))
        ramp_tr = al.estimate_transition(
            secs_r, rtts_r, set(), approx_sec=39000, direction="exit", baseline_ms=35.0
        )
        self.assertIsNotNone(ramp_tr)
        self.assertEqual(ramp_tr["model_shape"], "rtt_ramp")
        self.assertGreaterEqual(ramp_tr["ramp_span_s"], 600)

    def test_loss_only_flat_rtt_transition(self) -> None:
        """Flat 20ms RTT with 7% -> 0% loss (at_domestic signature) must be detected cleanly."""
        rng = random.Random(101)
        secs = list(range(37800, 41400))
        rtts = []
        for s in secs:
            p = 0.075 if s < 39600 else 0.001
            rtts.append(al.RTT_TIMEOUT if rng.random() < p else int(round((20.0 + rng.gauss(0, 0.4)) * 10)))
        tr = al.estimate_transition(
            secs, rtts, set(), approx_sec=39600, direction="exit", baseline_ms=20.0
        )
        self.assertIsNotNone(tr)
        self.assertIn(tr["model_shape"], ("loss_step", "loss_ramp"))
        self.assertLessEqual(abs(tr["est_sec"] - 39600), 240)
        self.assertGreaterEqual(tr["win_width_s"], 120)

    def test_periodic_42s_pulse_immunity(self) -> None:
        """Periodic 42s +100ms pulses on clean 45ms baseline (Amsterdam artifact) must not create false degradation."""
        rng = random.Random(99)
        secs = list(range(36000, 41400))
        rtts = []
        for s in secs:
            in_pulse = (s % 300) in range(5, 47)
            mu = 145.0 if in_pulse else 45.0
            rtts.append(int(round((mu + rng.gauss(0, 1.0)) * 10)))
        buckets = al.compute_minute_buckets(secs, rtts, set())
        res = al.detect_target_transitions(secs, rtts, set(), buckets, baseline_ms=45.0)
        self.assertIsNone(res["primary_entry"])
        self.assertIsNone(res["primary_exit"])


class TestNight1GoldenTwinRegression(unittest.TestCase):
    def test_night1_golden_twin_invariants(self) -> None:
        """Deterministic Night-1 twin: 20:39 restart, 22:10-22:34 outage+TTL shift, 42s AMS pulses, flat-RTT at_domestic loss."""
        rng = random.Random(20261215)
        cfg = al.load_config(APP_DIR / "config.json")
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            csv_path = logs_dir / "ping_2026-12-15.csv"
            meta_path = logs_dir / "meta_2026-12-15.jsonl"

            # Emit session_starts at 18:30, 20:39, 22:34
            meta_lines = [
                {"timestamp_local": "2026-12-15 18:30:00.000", "epoch_ms": _make_epoch_ms(15, 18, 30), "event_type": "session_start", "session_id": "s1", "utc_offset_s": 3600, "participant": {"wilaya": "06-Bejaia", "speed_tier": "600", "connection_type": "Ethernet"}},
                {"timestamp_local": "2026-12-15 20:39:30.000", "epoch_ms": _make_epoch_ms(15, 20, 39, 30), "event_type": "session_start", "session_id": "s2", "utc_offset_s": 3600, "participant": {"wilaya": "06-Bejaia", "speed_tier": "600", "connection_type": "Ethernet"}},
                {"timestamp_local": "2026-12-15 22:34:16.000", "epoch_ms": _make_epoch_ms(15, 22, 34, 16), "event_type": "session_start", "session_id": "s3", "utc_offset_s": 3600, "participant": {"wilaya": "06-Bejaia", "speed_tier": "600", "connection_type": "Ethernet"}},
                {"timestamp_local": "2026-12-15 21:00:00.000", "epoch_ms": _make_epoch_ms(15, 21, 0), "event_type": "cf_trace", "session_id": "s2", "ip": "197.114.x.x", "colo": "ALG", "loc": "DZ", "warp": "off", "clock_offset_s": -0.1},
            ]
            meta_path.write_text("\n".join(json.dumps(m) for m in meta_lines) + "\n", encoding="utf-8")

            # Build 18:30 -> 23:55 at true 1 Hz (matching real monitor cadence)
            t_start = _make_epoch_ms(15, 18, 30)
            t_end = _make_epoch_ms(15, 23, 55)
            t_2039 = _make_epoch_ms(15, 20, 39, 30)
            t_2210 = _make_epoch_ms(15, 22, 10, 42)
            t_2234 = _make_epoch_ms(15, 22, 34, 16)
            t_2254 = _make_epoch_ms(15, 22, 54, 30)
            t_2312 = _make_epoch_ms(15, 23, 12, 0)

            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                ep = t_start
                while ep <= t_end:
                    if t_2210 <= ep < t_2234:
                        ep += 1000
                        continue
                    dt = datetime.fromtimestamp(ep / 1000.0, tz=ALGERIA_TZ)
                    ts_s = dt.strftime("%Y-%m-%d %H:%M:%S.000")
                    sid = "s1" if ep < t_2039 else ("s2" if ep < t_2234 else "s3")
                    mono = (ep - t_start) / 1000.0

                    # home_ont (spotless)
                    w.writerow([ts_s, ep, "home_ont", "192.168.1.1", "OK", "0.6", "64", "192.168.1.1", sid, mono])
                    # cf_domestic (spotless)
                    w.writerow([ts_s, ep, "cf_domestic", "1.1.1.1", "OK", "17.0", "56", "1.1.1.1", sid, mono])

                    # at_domestic: 7.5% loss until 23:12 with flat 20ms RTT, TTL shifts 53->55 after outage
                    at_ttl = 53 if ep < t_2234 else 55
                    at_lost = (ep < t_2312) and (rng.random() < 0.08)
                    w.writerow([ts_s, ep, "at_domestic", "197.112.104.251", "TIMEOUT" if at_lost else "OK", "" if at_lost else "20.5", "" if at_lost else str(at_ttl), "" if at_lost else "197.112.104.251", sid, mono])

                    # eu_frankfurt: already degraded from 18:30 (95ms/20% loss, TTL 51), shifts after outage to 52ms/3.5% TTL 45, exits 22:54:30 -> 44ms/0%
                    if ep < t_2234:
                        fr_ttl, fr_rtt, fr_p = 51, 95.0, 0.20
                    elif ep < t_2254:
                        fr_ttl, fr_rtt, fr_p = 45, 52.0, 0.035
                    else:
                        fr_ttl, fr_rtt, fr_p = 45, 44.0, 0.0
                    fr_lost = rng.random() < fr_p
                    w.writerow([ts_s, ep, "eu_frankfurt", "108.61.210.117", "TIMEOUT" if fr_lost else "OK", "" if fr_lost else f"{fr_rtt + rng.gauss(0, 0.8):.1f}", "" if fr_lost else str(fr_ttl), "" if fr_lost else "108.61.210.117", sid, mono])

                    # eu_amsterdam: degraded before 22:54:30, PLUS 42s +100ms 5-min pulses even after exit!
                    in_pulse = ((ep // 1000) % 300) in range(5, 47)
                    ams_base = 55.0 if ep < t_2254 else 44.0
                    ams_rtt = ams_base + (100.0 if in_pulse else 0.0)
                    ams_lost = (ep < t_2254) and (rng.random() < 0.05)
                    w.writerow([ts_s, ep, "eu_amsterdam", "108.61.198.102", "TIMEOUT" if ams_lost else "OK", "" if ams_lost else f"{ams_rtt + rng.gauss(0, 0.8):.1f}", "" if ams_lost else "46", "" if ams_lost else "108.61.198.102", sid, mono])

                    ep += 1000

            rep = al.analyze_session(logs_dir, "2026-12-15", cfg)
            # 1. Status must NOT be DESCRIPTIVE_COMPLETE due to outage & route/TTL shift
            self.assertEqual(rep["sync"]["status_code"], "DESCRIPTIVE_WITH_CAVEATS")
            # 2. NO fake 20:4x entries on any target!
            for tid in ("eu_frankfurt", "eu_amsterdam", "at_domestic"):
                pe = rep["targets"][tid]["transitions"]["primary_entry"]
                self.assertIsNone(pe, f"Unexpected non-censored entry on {tid}: {pe}")
                self.assertEqual(rep["targets"][tid]["transitions"]["entry_status"], "LEFT_CENSORED")
            # 3. Real exits detected accurately!
            fr_ex = rep["targets"]["eu_frankfurt"]["transitions"]["primary_exit"]
            self.assertIsNotNone(fr_ex)
            self.assertTrue("22:50:00" <= fr_ex["est_hms"] <= "22:59:00", fr_ex)
            at_ex = rep["targets"]["at_domestic"]["transitions"]["primary_exit"]
            self.assertIsNotNone(at_ex)
            self.assertTrue("23:06:00" <= at_ex["est_hms"] <= "23:18:00", at_ex)


class TestTimestampsPrivacyAndReliability(unittest.TestCase):
    def test_fixed_utc_plus_1_and_piecewise_clock_correction(self) -> None:
        """epoch_ms maps to fixed UTC+01:00 (ignoring wrong local DST text) & piecewise cf_trace offset fixes drift."""
        cfg = al.load_config(APP_DIR / "config.json")
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            # Simulate a PC in Paris summer DST (+02:00) AND a drifted session (-3600s behind real time)
            real_ep = _make_epoch_ms(15, 22, 30, 0)  # 22:30:00 UTC+01:00
            drifted_ep = real_ep - 3600_000          # PC clock behind by 1 hour (wall - cf_ts = -3600s)
            (logs_dir / "meta_2026-12-15.jsonl").write_text(
                json.dumps({
                    "timestamp_local": "2026-12-15 23:30:00.000",  # misleading local string
                    "epoch_ms": drifted_ep,
                    "event_type": "cf_trace",
                    "session_id": "drift1",
                    "ip": "197.114.x.x",
                    "colo": "ALG",
                    "cf_ts": real_ep / 1000.0,
                    "clock_offset_s": -3600.0,
                }) + "\n",
                encoding="utf-8",
            )
            with open(logs_dir / "ping_2026-12-15.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                w.writerow(["2026-12-15 23:30:00.000", drifted_ep, "home_ont", "192.168.1.1", "OK", "0.5", "64", "192.168.1.1", "drift1", "1.0"])

            rep = al.analyze_session(logs_dir, "2026-12-15", cfg)
            self.assertTrue(rep["quality"]["clock_corrected"])
            self.assertGreaterEqual(rep["quality"]["max_abs_clock_offset_s"], 3599.0)
            # Corrected timestamp should land at 22:30:00 (session sec = 10h30m = 37800s)
            self.assertEqual(rep["targets"]["home_ont"]["sec"][0], 10 * 3600 + 30 * 60)

    def test_monotonic_worker_backward_clock_resilience(self) -> None:
        """Backward wall-clock jump of -3600s must never freeze worker_loop."""
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            csv_w = pm.DailyCsvWriter(logs_dir)
            meta_w = pm.DailyMetaWriter(logs_dir)
            st = pm.TargetState("home_ont", "Home", "127.0.0.1", "control", False)
            stop_ev = threading.Event()
            alerts: collections.deque = collections.deque(maxlen=10)
            alerts_lock = threading.Lock()

            call_cnt = {"n": 0}
            t0_wall = 1797355400.0

            def fake_time() -> float:
                call_cnt["n"] += 1
                # Jump wall clock backward by 1 hour after first call!
                return t0_wall - 3600.0 if call_cnt["n"] > 1 else t0_wall

            class DummyIcmp:
                def __init__(self, payload_bytes: int = 32) -> None:
                    pass
                def __enter__(self):
                    return self
                def __exit__(self, *a):
                    pass
                def ping(self, ip: str, timeout_ms: int = 1000) -> icmp_win32.PingResult:
                    return icmp_win32.PingResult("OK", 1.0, 64, ip, 0)

            base_m = pm.time.monotonic()
            with mock.patch.object(pm, "Win32IcmpClient", DummyIcmp), mock.patch.object(pm.time, "time", side_effect=fake_time):
                th = threading.Thread(
                    target=pm.worker_loop,
                    args=(st, 0.0, 0.05, 200, 32, base_m, "sess1", base_m, csv_w, meta_w, None, None, alerts, alerts_lock, stop_ev),
                )
                th.start()
                pm.time.sleep(0.25)
                stop_ev.set()
                th.join(timeout=2.0)
            csv_w.close()
            self.assertFalse(th.is_alive())
            self.assertGreaterEqual(st.sent, 3, "worker_loop stalled on backward wall-clock jump!")

    def test_allowlist_sanitizer_session_sliced_csv_pppoe_and_formulas(self) -> None:
        """Allowlist sanitizer masks hops<=3 + clears rDNS + drops unknown keys; export slices noon-to-noon & neutralizes formulas."""
        raw_ev = {
            "timestamp_local": "2026-12-15 21:00:00.000",
            "epoch_ms": _make_epoch_ms(15, 21, 0),
            "event_type": "route_snapshot",
            "reason": "startup",
            "hop2_ip": "197.114.128.1",
            "hop3_ip": "10.104.22.5",
            "bng_ip": "197.114.128.1",
            "secret_extra_leak": "DO_NOT_EXPORT",
            "detected_transits": ["Cogent (AS174)"],
            "traces": {
                "eu_madrid": [
                    {"hop": 1, "ip": "192.168.1.1", "status": "TTL_EXPIRED", "rtt_ms": 1.0, "rdns": "myrouter.home", "carrier": None},
                    {"hop": 2, "ip": "197.114.128.1", "status": "TTL_EXPIRED", "rtt_ms": 5.0, "rdns": "bng-bejaia.at.dz", "carrier": None},
                    {"hop": 3, "ip": "10.104.22.5", "status": "TTL_EXPIRED", "rtt_ms": 7.0, "rdns": "agg3.local", "carrier": None},
                    {"hop": 7, "ip": "172.29.24.38", "status": "TTL_EXPIRED", "rtt_ms": 14.0, "rdns": None, "carrier": None},
                    {"hop": 10, "ip": "130.117.49.189", "status": "TTL_EXPIRED", "rtt_ms": 36.0, "rdns": "be3366.mad05.atlas.cogentco.com", "carrier": "Cogent (AS174)"},
                ]
            },
        }
        san = al._sanitize_meta_record(raw_ev)
        self.assertNotIn("secret_extra_leak", san)
        self.assertEqual(san["hop2_ip"], "197.114.x.x")
        self.assertEqual(san["hop3_ip"], "10.104.x.x")
        self.assertEqual(san["bng_ip"], "197.114.x.x")
        hops = san["traces"]["eu_madrid"]
        for h in hops[:3]:
            self.assertIn(".x.x", h["ip"])
            self.assertIsNone(h["rdns"])
        self.assertEqual(hops[3]["ip"], "172.29.24.38")
        self.assertEqual(hops[4]["ip"], "130.117.49.189")
        self.assertEqual(hops[4]["rdns"], "be3366.mad05.atlas.cogentco.com")

        # session_start home_ont masking
        ss_san = al._sanitize_meta_record({
            "timestamp_local": "2026-12-15 21:00:00.000",
            "epoch_ms": _make_epoch_ms(15, 21, 0),
            "event_type": "session_start",
            "auto_gateway_ip": "197.114.128.1",
            "targets": [{"id": "home_ont", "ip": "197.114.128.1", "layer": "control", "is_router_hop": False}],
            "unknown_key": "strip_me",
        })
        self.assertNotIn("unknown_key", ss_san)
        self.assertEqual(ss_san["auto_gateway_ip"], "197.114.x.x")
        self.assertEqual(ss_san["targets"][0]["ip"], "197.114.x.x")

        # Session-sliced CSV + PPPoE public home_ont masking + formula neutralization
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            c1 = logs_dir / "ping_2026-12-15.csv"
            c2 = logs_dir / "ping_2026-12-16.csv"
            with open(c1, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                # Before noon Day D -> MUST be sliced out!
                w.writerow(["2026-12-15 11:00:00.000", _make_epoch_ms(15, 11, 0), "home_ont", "197.114.99.1", "OK", "1.0", "64", "197.114.99.1", "s0", "1.0"])
                # Inside session + PPPoE public gateway + formula payload
                w.writerow(["2026-12-15 21:00:00.000", _make_epoch_ms(15, 21, 0), "home_ont", "197.114.99.1", "OK", "1.0", "64", "197.114.99.1", "=CMD()", "2.0"])
            with open(c2, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                # After noon Day D+1 -> MUST be sliced out!
                w.writerow(["2026-12-16 13:00:00.000", _make_epoch_ms(16, 13, 0), "home_ont", "197.114.99.1", "OK", "1.0", "64", "197.114.99.1", "s2", "3.0"])

            sliced = al.sanitize_and_slice_csv([c1, c2], "2026-12-15")
            rows = list(csv.DictReader(io.StringIO(sliced)))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["ip"], "197.114.x.x")
            self.assertEqual(rows[0]["reply_ip"], "197.114.x.x")
            self.assertEqual(rows[0]["session_id"], "'=CMD()")

    def test_xss_escaping_and_malformed_jsonl_resilience(self) -> None:
        """<!--<script> payloads are escaped as \\u003c and malformed list-valued wall_delta_s does not crash."""
        cfg = al.load_config(APP_DIR / "config.json")
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            ep = _make_epoch_ms(15, 21, 0)
            (logs_dir / "meta_2026-12-15.jsonl").write_text(
                "\n".join([
                    json.dumps({"timestamp_local": "2026-12-15 21:00:00.000", "epoch_ms": ep, "event_type": "sleep_or_clock_gap", "wall_delta_s": [1, 2, 3]}),
                    json.dumps({"timestamp_local": "2026-12-15 21:00:05.000", "epoch_ms": ep + 5000, "event_type": "cf_trace", "ip": "197.114.x.x", "colo": "<!--<script>alert(1)</script>", "prev_colo": "ALG", "colo_changed": True}),
                ]) + "\n",
                encoding="utf-8",
            )
            with open(logs_dir / "ping_2026-12-15.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                w.writerow(["2026-12-15 21:00:00.000", ep, "home_ont", "192.168.1.1", "OK", "0.5", "64", "192.168.1.1", "s1", "1.0"])

            rep = al.analyze_session(logs_dir, "2026-12-15", cfg)
            html_out = al.build_html_report(rep, [])
            self.assertNotIn("<!--<script>alert(1)</script>", html_out)
            self.assertIn("\\u003c!--\\u003cscript\\u003e", html_out)

    def test_remote_icmp_vs_local_os_errors_and_no_lan_control(self) -> None:
        """Remote HOST_UNREACH never blanks other targets; missing home_ont yields NO_LAN_CONTROL."""
        cfg = al.load_config(APP_DIR / "config.json")
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            ep = _make_epoch_ms(15, 21, 0)
            with open(logs_dir / "ping_2026-12-15.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                # No home_ont rows at all!
                w.writerow(["2026-12-15 21:00:00.000", ep, "eu_madrid", "208.76.222.30", "HOST_UNREACH", "", "", "195.22.198.20", "s1", "1.0"])
                w.writerow(["2026-12-15 21:00:00.000", ep, "eu_frankfurt", "108.61.210.117", "OK", "45.0", "51", "108.61.210.117", "s1", "1.0"])
                w.writerow(["2026-12-15 21:00:10.000", ep + 10000, "eu_madrid", "208.76.222.30", "OS_ERROR", "", "", "", "s1", "11.0"])
                w.writerow(["2026-12-15 21:00:10.000", ep + 10000, "eu_frankfurt", "108.61.210.117", "OK", "45.0", "51", "108.61.210.117", "s1", "11.0"])

            rep = al.analyze_session(logs_dir, "2026-12-15", cfg)
            self.assertEqual(rep["sync"]["status_code"], "NO_LAN_CONTROL")
            # At 21:00:00, HOST_UNREACH on eu_madrid is a remote ICMP error -> eu_frankfurt MUST remain clean!
            # At 21:00:10, OS_ERROR on eu_madrid IS a local OS error -> eu_frankfurt at 21:00:10 IS excluded!
            self.assertEqual(rep["targets"]["eu_madrid"]["remote_errors"], 1)
            self.assertEqual(rep["targets"]["eu_madrid"]["local_errors"], 1)
            self.assertEqual(rep["targets"]["eu_frankfurt"]["sent"], 1)
            self.assertEqual(rep["targets"]["eu_frankfurt"]["excluded_local_samples"], 1)


    def test_5step_profile_wizard_ftth_plan_alert_and_navigation(self) -> None:
        """5-step setup validates closed 1-9 speed tiers, Idoom Fibre offers, Beta alert, B/R back, 0 cancel, and keep-current."""
        from unittest.mock import patch

        self.assertEqual(pm.sanitize_ftth_plan("1"), "Idoom Fibre")
        self.assertEqual(pm.sanitize_ftth_plan("normal"), "Idoom Fibre")
        self.assertEqual(pm.sanitize_ftth_plan("2"), "Idoom Fibre Gamers")
        self.assertEqual(pm.sanitize_ftth_plan("idoom fibre gamers"), "Idoom Fibre Gamers")
        self.assertEqual(pm.sanitize_ftth_plan("unknown"), "Unspecified")
        self.assertEqual(
            pm.SPEED_TIER_CHOICES,
            {"1": "15M", "2": "20M", "3": "60M", "4": "120M", "5": "240M", "6": "480M", "7": "600M", "8": "1G", "9": "1.5G"},
        )

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            # First-run R on step 1 raises _SetupBackToLang
            with self.assertRaises(pm._SetupBackToLang):
                with patch("builtins.input", side_effect=["r"]):
                    pm.load_or_setup_participant(td_p, force_setup=True, interactive=True, lang="fr", first_run=True)

            # Reject free-text speed '500M', backtrack with 'r', pick 06 / [7] 600M / [2] Idoom Fibre Gamers / [1] Ethernet / [2] Alert ON
            inputs = iter(["16", "r", "06", "500M", "7", "2", "1", "2"])
            with patch("builtins.input", side_effect=lambda _: next(inputs)):
                res = pm.load_or_setup_participant(td_p, force_setup=True, interactive=True, lang="fr", first_run=True)
            self.assertEqual(
                res,
                {"wilaya": "06-Bejaia", "speed_tier": "600M", "ftth_plan": "Idoom Fibre Gamers", "connection_type": "Ethernet"},
            )
            self.assertTrue(pm.load_peak_alert_pref(td_p))

            # Edit mode: Enter keeps existing values & alert ON; change offer to [1] Idoom Fibre
            inputs = iter(["", "", "1", "", ""])
            with patch("builtins.input", side_effect=lambda _: next(inputs)):
                res2 = pm.load_or_setup_participant(td_p, force_setup=True, interactive=True, lang="en", first_run=False)
            self.assertEqual(
                res2,
                {"wilaya": "06-Bejaia", "speed_tier": "600M", "ftth_plan": "Idoom Fibre", "connection_type": "Ethernet"},
            )
            self.assertTrue(pm.load_peak_alert_pref(td_p))

            # Edit mode: 0 cancels without overwriting saved profile
            inputs = iter(["31", "0"])
            with patch("builtins.input", side_effect=lambda _: next(inputs)):
                res3 = pm.load_or_setup_participant(td_p, force_setup=True, interactive=True, lang="en", first_run=False)
            self.assertIsNone(res3)
            saved = json.loads((td_p / "participant.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["ftth_plan"], "Idoom Fibre")

            # Verify allowlist sanitizer preserves ftth_plan in exported meta
            meta_p = td_p / "meta_2026-12-16.jsonl"
            meta_p.write_text(
                json.dumps({
                    "timestamp_local": "2026-12-16 20:00:00.000",
                    "epoch_ms": _make_epoch_ms(16, 20, 0),
                    "event_type": "session_start",
                    "participant": saved,
                }) + "\n",
                encoding="utf-8",
            )
            san_jsonl = al.sanitize_meta_files([meta_p], session_date_str="2026-12-16")
            san_ev = json.loads(san_jsonl.strip().splitlines()[0])
            self.assertEqual(san_ev["participant"]["ftth_plan"], "Idoom Fibre")

    def test_adaptive_peak_alert_multi_wilaya_cold_start_and_lan_guard(self) -> None:
        """AdaptivePeakDetector works for high-baseline southern wilayas, cold mid-peak starts, and suppresses LAN glitches."""
        import peak_alert as pa

        t0 = 1797400000.0
        south_bases = {
            "eu_madrid": 55.0,
            "eu_ovh_france": 64.0,
            "eu_frankfurt": 68.0,
            "eu_amsterdam": 72.0,
            "eu_hetzner_de": 76.0,
        }

        # 1. High-baseline southern wilaya full OFF_PEAK -> PEAK -> OFF_PEAK cycle
        det = pa.AdaptivePeakDetector(window_s=30, confirm_enter_s=15, confirm_exit_s=25)
        evs = []
        for sec in range(240):
            t = t0 + sec
            det.ingest(t, "home_ont", "OK", 0.8)
            for tid, base in south_bases.items():
                if sec < 60 or sec >= 150:
                    det.ingest(t, tid, "OK", base + (sec % 3) * 0.5)
                else:
                    if (sec + len(tid)) % 20 == 0:
                        det.ingest(t, tid, "TIMEOUT", None)
                    else:
                        det.ingest(t, tid, "OK", base + 32.0 + (sec % 7) * 2.0)
            ev = det.evaluate(t, silent_init=False)
            if ev:
                evs.append(ev)
        self.assertEqual(evs, ["PEAK_START", "PEAK_END"])

        # 2. Cold-start mid-peak (zero history) -> silent PEAK -> clean PEAK_END (even if 1 outlier stays broken!)
        det2 = pa.AdaptivePeakDetector(window_s=30, confirm_enter_s=15, confirm_exit_s=25)
        evs2 = []
        for sec in range(180):
            t = t0 + sec
            det2.ingest(t, "home_ont", "OK", 0.8)
            for tid, base in south_bases.items():
                if tid == "eu_hetzner_de":
                    # Permanently broken single host (15% loss, +40ms) must NOT trap PEAK_END!
                    lost = (sec % 7 == 0)
                    det2.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 40.0)
                elif sec < 90:
                    if (sec + len(tid)) % 8 == 0:
                        det2.ingest(t, tid, "TIMEOUT", None)
                    else:
                        det2.ingest(t, tid, "OK", base + 35.0 + (sec % 6) * 5.0)
                else:
                    det2.ingest(t, tid, "OK", base + 0.5)
            ev = det2.evaluate(t, silent_init=(sec < 35))
            if sec >= 35 and ev:
                evs2.append(ev)
        self.assertEqual(evs2, ["PEAK_END"])

        # 3. Single broken outlier (15% loss) + 1 degraded host (2/5 = 40% minority) must NOT trigger PEAK_START!
        det_min = pa.AdaptivePeakDetector(window_s=30, confirm_enter_s=15, confirm_exit_s=25)
        evs_min = []
        for sec in range(150):
            t = t0 + sec
            det_min.ingest(t, "home_ont", "OK", 0.7)
            for tid, base in south_bases.items():
                if tid in ("eu_hetzner_de", "eu_madrid") and sec >= 40:
                    lost = (sec % 10 == 0)
                    det_min.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 60.0)
                else:
                    det_min.ingest(t, tid, "OK", base)
            ev = det_min.evaluate(t, silent_init=False)
            if ev:
                evs_min.append(ev)
        self.assertEqual(evs_min, [])

        # 4. Local LAN glitch (home_ont 20% loss) -> zero false alerts
        det3 = pa.AdaptivePeakDetector(window_s=30, confirm_enter_s=15, confirm_exit_s=25)
        evs3 = []
        for sec in range(150):
            t = t0 + sec
            if sec < 50:
                det3.ingest(t, "home_ont", "OK", 0.7)
                for tid, base in south_bases.items():
                    det3.ingest(t, tid, "OK", base)
            else:
                lost = (sec % 5 == 0)
                det3.ingest(t, "home_ont", "TIMEOUT" if lost else "OK", None if lost else 0.7)
                for tid, base in south_bases.items():
                    det3.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 40.0)
            ev = det3.evaluate(t, silent_init=False)
            if ev:
                evs3.append(ev)
        self.assertEqual(evs3, [])

    def test_peak_alert_full_learning_window_partial_vs_real_peak_and_valve_carrier(self) -> None:
        """INIT holds for full 60s even with silent_init=True; 3/5 partial stays silent PARTIAL; >=4/5 triggers PEAK."""
        import peak_alert as pa

        # 0. Official Valve AS32590 carrier recognition
        self.assertEqual(
            icmp_win32.classify_transit_ip("155.133.246.34", "155-133-246-34.valve.net"),
            "Valve (AS32590)",
        )
        self.assertEqual(icmp_win32.classify_transit_ip("162.254.196.66"), "Valve (AS32590)")

        t0 = 1797450000.0
        bases = {
            "eu_madrid": 32.0,
            "eu_ovh_france": 50.0,
            "eu_frankfurt": 47.0,
            "eu_amsterdam": 58.0,
            "eu_hetzner_de": 70.0,
        }
        det = pa.AdaptivePeakDetector(
            eu_targets=bases.keys(),
            window_s=60,
            confirm_enter_s=90,
            confirm_exit_s=90,
        )

        # 1. Full 60s LEARNING window (silent_init=True must NOT force early exit at 30s or 55s!)
        for sec in range(62):
            t = t0 + sec
            det.ingest(t, "home_ont", "OK", 0.7)
            for tid, base in bases.items():
                det.ingest(t, tid, "OK", base + (sec % 2) * 0.5)
            ev = det.evaluate(t, silent_init=(sec < 62))
            self.assertIsNone(ev)
            snap = det.status_snapshot()
            if sec in (30, 50, 55):
                self.assertEqual(snap["state"], "INIT", f"Exited INIT early at sec={sec}")
                self.assertGreater(snap["learning_remaining_s"], 0)
        self.assertEqual(det.status_snapshot()["state"], "OFF_PEAK")
        self.assertEqual(det.status_snapshot()["learning_remaining_s"], 0)

        # 2. Partial congestion (3/5: chronic Hetzner + Frankfurt + Madrid wave; OVH & Amsterdam clean) -> silent PARTIAL
        partial_evs = []
        for sec in range(62, 240):
            t = t0 + sec
            det.ingest(t, "home_ont", "OK", 0.7)
            for tid, base in bases.items():
                if tid in ("eu_hetzner_de", "eu_frankfurt", "eu_madrid"):
                    lost = (sec % 10 == 0)
                    det.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 45.0)
                else:
                    det.ingest(t, tid, "OK", base)
            ev = det.evaluate(t, silent_init=False)
            if ev:
                partial_evs.append(ev)
        self.assertEqual(partial_evs, [], "3/5 partial congestion must NOT trigger PEAK_START")
        self.assertEqual(det.status_snapshot()["state"], "PARTIAL")

        # 3. Broad EU-wide real PEAK (4/5 degraded for >=90s) -> PEAK_START, then recover 4/5 (Hetzner stays broken) -> PEAK_END
        full_evs = []
        for sec in range(240, 620):
            t = t0 + sec
            det.ingest(t, "home_ont", "OK", 0.7)
            for tid, base in bases.items():
                if tid == "eu_hetzner_de":
                    lost = (sec % 8 == 0)
                    det.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 35.0)
                elif sec < 400 and tid in ("eu_frankfurt", "eu_madrid", "eu_ovh_france"):
                    lost = (sec % 12 == 0)
                    det.ingest(t, tid, "TIMEOUT" if lost else "OK", None if lost else base + 50.0)
                else:
                    det.ingest(t, tid, "OK", base)
            ev = det.evaluate(t, silent_init=False)
            if ev:
                full_evs.append(ev)
        self.assertEqual(full_evs, ["PEAK_START", "PEAK_END"])
        self.assertEqual(det.status_snapshot()["state"], "OFF_PEAK")


    def test_readonly_update_checker_semver_cache_and_offline_safety(self) -> None:
        """Read-only update checker compares semver, caches for 6h, parses redirect tags, and fails silently offline."""
        from unittest.mock import patch
        import update_check as uc

        self.assertTrue(uc.is_newer_version("1.1.0", "1.0.1"))
        self.assertTrue(uc.is_newer_version("v1.0.2", "1.0.1"))
        self.assertFalse(uc.is_newer_version("1.0.1", "1.0.1"))
        self.assertFalse(uc.is_newer_version("1.0.0", "1.0.1"))
        self.assertEqual(
            uc.extract_version_from_url("https://github.com/touhamii/FTTH-DZ-Peak-Monitor/releases/tag/v1.2.0"),
            "1.2.0",
        )

        with tempfile.TemporaryDirectory() as td:
            app_d = Path(td)
            # 1. Newer version detected and cached
            with patch.object(uc, "fetch_latest_version", return_value="1.2.0") as m_fetch:
                self.assertEqual(uc.check_for_update(app_d, local_version="1.0.1"), "1.2.0")
                self.assertEqual(m_fetch.call_count, 1)
                # Second call hits 6h cache (no network call)
                self.assertEqual(uc.check_for_update(app_d, local_version="1.0.1"), "1.2.0")
                self.assertEqual(m_fetch.call_count, 1)
                # Already up-to-date against cached 1.2.0 -> None
                self.assertIsNone(uc.check_for_update(app_d, local_version="1.2.0"))

            # 2. Offline / network error returns None cleanly without crashing
            app_d2 = Path(td) / "offline"
            app_d2.mkdir()
            with patch.object(uc, "fetch_latest_version", return_value=None):
                self.assertIsNone(uc.check_for_update(app_d2, local_version="1.0.1"))

    def test_prefix_masking_for_csv_reply_ip_and_hop4_in_subscriber_prefix(self) -> None:
        """BNG reply_ip in CSV (e.g. NET_UNREACH) and hop>=4 inside participant /16 must be masked; Tier-1 kept."""
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            ep = _make_epoch_ms(15, 21, 0)
            meta_p = logs_dir / "meta_2026-12-15.jsonl"
            meta_p.write_text(
                "\n".join([
                    json.dumps({
                        "timestamp_local": "2026-12-15 21:00:00.000",
                        "epoch_ms": ep,
                        "event_type": "cf_trace",
                        "ip": "197.114.x.x",
                        "colo": "ALG",
                        "loc": "DZ",
                    }),
                    json.dumps({
                        "timestamp_local": "2026-12-15 21:00:05.000",
                        "epoch_ms": ep + 5000,
                        "event_type": "route_snapshot",
                        "reason": "startup",
                        "hop2_ip": "197.114.128.1",
                        "detected_transits": ["Cogent (AS174)"],
                        "traces": {
                            "eu_frankfurt": [
                                {"hop": 1, "ip": "192.168.1.1", "status": "TTL_EXPIRED", "rtt_ms": 0.5, "rdns": "lan.local", "carrier": None},
                                {"hop": 4, "ip": "197.114.200.5", "status": "TTL_EXPIRED", "rtt_ms": 9.0, "rdns": "bng4-bejaia.at.dz", "carrier": None},
                                {"hop": 8, "ip": "130.117.49.189", "status": "TTL_EXPIRED", "rtt_ms": 36.0, "rdns": "atlas.cogentco.com", "carrier": "Cogent (AS174)"},
                            ]
                        },
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            csv_p = logs_dir / "ping_2026-12-15.csv"
            with open(csv_p, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                # Subscriber BNG NET_UNREACH on an EU target -> reply_ip MUST be masked!
                w.writerow(["2026-12-15 21:00:00.000", ep, "eu_frankfurt", "108.61.210.117", "NET_UNREACH", "", "", "197.114.0.1", "s1", "1.0"])
                # Distant Tier-1 HOST_UNREACH -> reply_ip stays unmasked for diagnostics!
                w.writerow(["2026-12-15 21:00:01.000", ep + 1000, "eu_madrid", "208.76.222.30", "HOST_UNREACH", "", "", "195.22.198.20", "s1", "2.0"])

            san_meta = al.sanitize_meta_files([meta_p], session_date_str="2026-12-15")
            rs = [json.loads(ln) for ln in san_meta.splitlines() if '"route_snapshot"' in ln][0]
            hops = rs["traces"]["eu_frankfurt"]
            self.assertEqual(hops[1]["ip"], "197.114.x.x")
            self.assertIsNone(hops[1]["rdns"])
            self.assertEqual(hops[2]["ip"], "130.117.49.189")
            self.assertEqual(hops[2]["rdns"], "atlas.cogentco.com")

            # Sibling meta auto-discovery masks BNG reply_ip even without explicit prefix argument
            sliced = al.sanitize_and_slice_csv([csv_p], "2026-12-15")
            rows = list(csv.DictReader(io.StringIO(sliced)))
            self.assertEqual(rows[0]["reply_ip"], "197.114.x.x")
            self.assertEqual(rows[1]["reply_ip"], "195.22.198.20")

    def test_route_change_detector_rejects_single_snapshot_loss_dropout(self) -> None:
        """Single-snapshot DE-CIX timeout under loss (21:10:49) must NOT fire; real hop/TTL shift (22:34) MUST fire."""
        cfg = al.load_config(APP_DIR / "config.json")
        with tempfile.TemporaryDirectory() as td:
            logs_dir = Path(td)
            def _mk_trace(with_decix: bool, final_hop: int) -> list:
                hops = [{"hop": 1, "ip": "192.168.1.1", "status": "TTL_EXPIRED", "rtt_ms": 0.5, "rdns": None, "carrier": None}]
                if with_decix:
                    hops.append({"hop": 9, "ip": "80.81.193.1", "status": "TTL_EXPIRED", "rtt_ms": 50.0, "rdns": "de-cix.net", "carrier": "DE-CIX Frankfurt"})
                hops.append({"hop": final_hop, "ip": "108.61.210.117", "status": "OK", "rtt_ms": 48.0, "rdns": None, "carrier": None})
                return hops

            meta_events = [
                {"timestamp_local": "2026-12-15 20:40:00.000", "epoch_ms": _make_epoch_ms(15, 20, 40), "event_type": "route_snapshot", "reason": "startup", "traces": {"eu_frankfurt": _mk_trace(True, 14)}},
                # Transient dropout under loss (same 14 hops, DE-CIX returns next snapshot)
                {"timestamp_local": "2026-12-15 21:10:49.000", "epoch_ms": _make_epoch_ms(15, 21, 10, 49), "event_type": "route_snapshot", "reason": "periodic_30m", "traces": {"eu_frankfurt": _mk_trace(False, 14)}},
                {"timestamp_local": "2026-12-15 21:41:00.000", "epoch_ms": _make_epoch_ms(15, 21, 41), "event_type": "route_snapshot", "reason": "periodic_30m", "traces": {"eu_frankfurt": _mk_trace(True, 14)}},
                # Real route shift at 22:34:43 (14 -> 13 hops, persists across 2 snapshots)
                {"timestamp_local": "2026-12-15 22:34:43.000", "epoch_ms": _make_epoch_ms(15, 22, 34, 43), "event_type": "route_snapshot", "reason": "startup", "traces": {"eu_frankfurt": _mk_trace(False, 13)}},
                {"timestamp_local": "2026-12-15 23:04:43.000", "epoch_ms": _make_epoch_ms(15, 23, 4, 43), "event_type": "route_snapshot", "reason": "periodic_30m", "traces": {"eu_frankfurt": _mk_trace(False, 13)}},
            ]
            (logs_dir / "meta_2026-12-15.jsonl").write_text(
                "\n".join(json.dumps(e) for e in meta_events) + "\n", encoding="utf-8"
            )
            with open(logs_dir / "ping_2026-12-15.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(pm.CSV_HEADER)
                ep = _make_epoch_ms(15, 20, 40)
                w.writerow(["2026-12-15 20:40:00.000", ep, "home_ont", "192.168.1.1", "OK", "0.5", "64", "192.168.1.1", "s1", "1.0"])
                w.writerow(["2026-12-15 20:40:00.000", ep, "eu_frankfurt", "108.61.210.117", "OK", "48.0", "51", "108.61.210.117", "s1", "1.0"])

            rep = al.analyze_session(logs_dir, "2026-12-15", cfg)
            changes = [c for c in rep["route_changes_detected"] if c["target_id"] == "eu_frankfurt"]
            self.assertEqual(len(changes), 1, f"Expected exactly 1 real route shift, got: {changes}")
            self.assertEqual(changes[0]["hms"], "22:34:43")

    def test_ar1_null_multitrial_false_positive_rate_bound(self) -> None:
        """Multi-trial (N=40) AR(1) phi=0.97 null must keep false-positive rate <= 15%."""
        n_trials = 40
        fp = 0
        phi = 0.97
        sigma = math.sqrt(1.0 - phi * phi) * 8.0
        secs = list(range(25000, 28600))
        for seed in range(n_trials):
            rng = random.Random(7000 + seed)
            x = 0.0
            rtts = []
            for _ in range(3600):
                x = phi * x + rng.gauss(0.0, sigma)
                rtts.append(int(round(max(10.0, 45.0 + x) * 10.0)))
            tr = al.estimate_transition(
                secs, rtts, set(), approx_sec=26800, direction="exit", baseline_ms=45.0
            )
            if tr is not None:
                fp += 1
        self.assertLessEqual(fp / n_trials, 0.15, f"AR(1) phi=0.97 FP rate too high: {fp}/{n_trials}")


class TestV12WanGuardDeadTargetRouteQualityAndWorstHour(unittest.TestCase):
    """v1.2.0 regression & adversarial suite covering peer-review must-fix & should-fix specs."""

    def test_home_ont_down_is_not_wan_event(self) -> None:
        """If home_ont fails alongside WAN targets (cable pull / Wi-Fi drop), classify as local outage, NOT WAN."""
        wan_ids = ["cf_domestic", "at_domestic", "eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]
        per_target = {t: {s: True for s in range(100, 200)} for t in wan_ids}
        home_ont = {s: True for s in range(100, 200)}
        for s in range(140, 152):  # 12s local cable pull: both home_ont and WAN fail
            home_ont[s] = False
            for t in wan_ids:
                per_target[t][s] = False

        res = we.detect_wan_blackouts(per_target, wan_ids, home_ont_sec_ok=home_ont)
        self.assertEqual(len(res["reconnect_events"]), 0)
        self.assertEqual(len(res["outage_events"]), 0)
        self.assertEqual(len(res["local_outage_events"]), 1)
        self.assertEqual(res["local_outage_events"][0]["duration_s"], 12)

    def test_wan_reconnect_cap_outage_merge_straggler_and_peak_immunity(self) -> None:
        """12s blackout -> WAN_RECONNECT (duration_s=12, straggler masked); 60s -> WAN_OUTAGE; flaps merged; 25% peak -> 0."""
        wan_ids = ["cf_domestic", "at_domestic", "eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]
        per_target = {t: {s: True for s in range(0, 1200)} for t in wan_ids}
        home_ont = {s: True for s in range(0, 1200)}

        # Event 1: 12s WAN reconnect (100..111) + 2s recovery straggler on eu_frankfurt (112..113)
        for s in range(100, 112):
            for t in wan_ids:
                per_target[t][s] = False
        per_target["eu_frankfurt"][112] = False
        per_target["eu_frankfurt"][113] = False

        # Event 2: two redial flaps separated by 3s gap (300..304 and 308..313) -> must merge into 1 event (duration 14s)
        for s in list(range(300, 305)) + list(range(308, 314)):
            for t in wan_ids:
                per_target[t][s] = False

        # Event 3: 60s real ISP outage (500..559) -> must be WAN_OUTAGE (> 45s cap), NEVER hidden as reconnect
        for s in range(500, 560):
            for t in wan_ids:
                per_target[t][s] = False

        # Heavy peak loss (25% random independent loss across 700..1199) -> must produce 0 false blackouts
        rng = random.Random(1234)
        for s in range(700, 1200):
            for t in wan_ids:
                if rng.random() < 0.25:
                    per_target[t][s] = False

        res = we.detect_wan_blackouts(per_target, wan_ids, home_ont_sec_ok=home_ont, route_or_ip_change_secs=[115])
        self.assertEqual(len(res["reconnect_events"]), 2, f"Expected 2 reconnects, got {res['reconnect_events']}")
        self.assertEqual(res["reconnect_events"][0]["duration_s"], 12)  # excludes straggler extension
        self.assertTrue(res["reconnect_events"][0]["ip_or_route_changed"])
        self.assertEqual(res["reconnect_events"][1]["duration_s"], 14)  # merged 300..313
        # Verify per-target recovery extension masked eu_frankfurt's 2s stragglers (112, 113) + 1s pre-onset (99)
        fra_masked = res["per_target_reconnect_secs"]["eu_frankfurt"]
        self.assertIn(99, fra_masked)
        self.assertIn(112, fra_masked)
        self.assertIn(113, fra_masked)
        self.assertNotIn(114, fra_masked)

        self.assertEqual(len(res["outage_events"]), 1)
        self.assertEqual(res["outage_events"][0]["kind"], "WAN_OUTAGE")
        self.assertEqual(res["outage_events"][0]["duration_s"], 60)

    def test_host_stall_is_not_wan_blackout(self) -> None:
        """A blackout overlapping an OS/CPU host stall (mono_s gap > 1.5s across >=3 targets) is excluded from WAN."""
        wan_ids = ["cf_domestic", "at_domestic", "eu_madrid", "eu_frankfurt", "eu_amsterdam"]
        per_target = {t: {s: True for s in range(100, 200)} for t in wan_ids}
        home_ont = {s: True for s in range(100, 200)}
        per_target_mono = {}
        for t in wan_ids:
            secs = list(range(100, 200))
            monos = []
            acc = 1000.0
            for s in secs:
                if s == 150:
                    acc += 4.2  # 4.2s OS scheduler stall
                else:
                    acc += 1.0
                monos.append(acc)
            per_target_mono[t] = (secs, monos)
        for s in range(149, 155):
            for t in wan_ids:
                per_target[t][s] = False

        stall_secs = we.detect_host_stalls(per_target_mono)
        self.assertIn(150, stall_secs)
        res = we.detect_wan_blackouts(per_target, wan_ids, home_ont_sec_ok=home_ont, host_stall_secs=stall_secs)
        self.assertEqual(len(res["reconnect_events"]), 0)
        self.assertEqual(len(res["outage_events"]), 0)
        self.assertEqual(len(res["host_stall_events"]), 1)

    def test_dead_target_with_live_siblings_vs_whole_corridor_outage(self) -> None:
        """Single dead target with live sibling is excluded only on dead interval; whole corridor down is NOT laundered."""
        eu_ids = [
            "eu_madrid", "cs2_madrid", "eu_ovh_france", "cs2_paris",
            "eu_frankfurt", "eu_hetzner_de", "eu_amsterdam", "cs2_amsterdam", "cs2_london",
        ]
        per_target = {t: {s: True for s in range(0, 2400)} for t in eu_ids}

        # Case A: cs2_paris alone dies for 700s (100..799) while sibling eu_ovh_france stays alive
        for s in range(100, 800):
            per_target["cs2_paris"][s] = False

        # Case B: BOTH Amsterdam targets die for 700s (1200..1899) -> whole nl_amsterdam corridor outage!
        for s in range(1200, 1900):
            per_target["eu_amsterdam"][s] = False
            per_target["cs2_amsterdam"][s] = False

        dead_ivs, corr_outages = we.detect_dead_target_intervals(per_target, eu_ids)
        # cs2_paris excluded ONLY on [100, 799] (keeps 0..99 and 800..2399 valid!)
        self.assertIn("cs2_paris", dead_ivs)
        self.assertEqual(dead_ivs["cs2_paris"], [(100, 799)])
        # Whole nl_amsterdam corridor MUST NOT be excluded as dead, and MUST emit CORRIDOR_UNREACHABLE
        self.assertNotIn("eu_amsterdam", dead_ivs)
        self.assertNotIn("cs2_amsterdam", dead_ivs)
        self.assertEqual(len(corr_outages), 1)
        self.assertEqual(corr_outages[0]["corridor"], "nl_amsterdam")
        self.assertEqual(corr_outages[0]["targets"], ["cs2_amsterdam", "eu_amsterdam"])

    def test_live_ring_buffer_mask_min20_and_peak_alert_pppoe_immunity(self) -> None:
        """TargetState ring buffer masks cleanly (min-20 guard, never negative); PeakDetector ignores PPPoE reconnects."""
        ts = pm.TargetState("eu_frankfurt", "EU Frankfurt", "108.61.210.117", "eu_final", False)
        for s in range(1000, 1060):
            if 1010 <= s < 1052:  # 42s masked blackout -> only 18 valid seconds remain (< 20)
                pr = icmp_win32.PingResult(status="TIMEOUT", rtt_ms=None, ttl=None, reply_ip=None)
            else:
                pr = icmp_win32.PingResult(status="OK", rtt_ms=45.0, ttl=52, reply_ip="108.61.210.117")
            ts.record(f"2026-12-19 01:50:{s - 1000:02d}.000", pr, epoch_s=float(s))
        masked = set(range(1010, 1052))
        snap_masked = ts.snapshot(masked_secs=masked)
        self.assertIsNone(snap_masked["w_loss_pct"])  # < 20 valid secs -> "--"
        self.assertEqual(snap_masked["w_valid"], 18)
        self.assertEqual(snap_masked["total_loss_pct"], 0.0)  # all 42 timeouts masked in clean TOT
        self.assertAlmostEqual(snap_masked["raw_total_loss_pct"], 70.0, places=1)  # raw untouched!
        self.assertGreaterEqual(snap_masked["timeouts"], 0)

        # AdaptivePeakDetector: 2 back-to-back 15s all-WAN blackouts must produce ZERO PEAK_START events
        wan_ids = ["cf_domestic", "at_domestic", "eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]
        eu_ids = ["eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]
        tracker = we.LiveWanTracker(wan_ids, eu_ids)
        det = pa.AdaptivePeakDetector(eu_targets=eu_ids)
        det.attach_wan_tracker(tracker)
        t0 = float(_make_epoch_ms(19, 1, 50, 0) // 1000)
        events = []
        for i in range(600):
            ts_s = t0 + i
            in_blackout = (120 <= i < 135) or (260 <= i < 275)
            tracker.ingest("home_ont", ts_s, True)
            det.ingest("home_ont", ts_s, "OK", 0.5)
            for tid in wan_ids:
                ok = not in_blackout
                tracker.ingest(tid, ts_s, ok)
                st = "OK" if ok else "TIMEOUT"
                rtt = 45.0 if ok else None
                det.ingest(tid, ts_s, st, rtt)
            ev = det.evaluate(ts_s)
            if ev is not None:
                events.append(ev)
        peak_starts = [e for e in events if e.get("event") == "PEAK_START"]
        self.assertEqual(len(peak_starts), 0, f"PPPoE reconnects caused false PEAK_START: {peak_starts}")

    def test_at_domestic_alone_cannot_flip_blackout_or_intl_outage(self) -> None:
        """Unreliable at_domestic dropping alone must NEVER flip all-WAN blackout or suppress INTL_OUTAGE (batch & live)."""
        wan_ids = ["cf_domestic", "at_domestic", "eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]
        eu_ids = ["eu_madrid", "eu_frankfurt", "eu_amsterdam", "cs2_paris"]

        # Scenario 1: at_domestic 100% down while cf_domestic & EU are OK -> ZERO blackouts, ZERO INTL_OUTAGE
        sec_ok_1 = {tid: {s: (tid != "at_domestic") for s in range(100, 140)} for tid in wan_ids}
        ont_1 = {s: True for s in range(100, 140)}
        res_1 = we.detect_wan_blackouts(sec_ok_1, wan_ids, home_ont_sec_ok=ont_1)
        self.assertEqual(len(res_1["events"]), 0)
        self.assertEqual(len(res_1["intl_outage_events"]), 0)

        # Scenario 2: Real INTL_OUTAGE (all EU 100% down for 15s, cf_domestic OK, at_domestic ALSO down) -> MUST detect INTL_OUTAGE!
        sec_ok_2 = {}
        for tid in wan_ids:
            sec_ok_2[tid] = {s: (tid == "cf_domestic") for s in range(200, 215)}
        ont_2 = {s: True for s in range(200, 215)}
        res_2 = we.detect_wan_blackouts(sec_ok_2, wan_ids, home_ont_sec_ok=ont_2)
        self.assertEqual(len(res_2["events"]), 0)
        self.assertEqual(len(res_2["intl_outage_events"]), 1)

        # Verify identical immunity in LiveWanTracker
        tracker = we.LiveWanTracker(wan_ids, eu_ids)
        for s in range(200, 215):
            tracker.ingest("home_ont", float(s), True)
            for tid in wan_ids:
                tracker.ingest(tid, float(s), tid == "cf_domestic")
        snap = tracker.status_snapshot()
        self.assertEqual(snap["active_state"], "INTL_OUTAGE")
        self.assertTrue(snap["intl_outage_active"])

    def test_sliding_worst_peak_hour_midnight_crossover_and_v12_config(self) -> None:
        """Sliding 60-min worst hour catches 23:30-00:30 midnight crossover, untrimmed aggregate + corridor summary flag single-endpoint collapse, and v1.2 config is valid."""
        # Build clean samples from 18:00 (21600s) to 02:00 (50400s):
        # 20:00-21:00 has 4% loss, 90ms RTT; 23:30-00:30 (41400..45000s) has 15% loss, 55ms RTT -> must pick 23:30-00:30!
        secs = list(range(21600, 50400))
        rtts = []
        for s in secs:
            if 41400 <= s < 45000:
                rtts.append(al.RTT_TIMEOUT if (s % 20 < 3) else 550)  # 15% loss, 55ms
            elif 28800 <= s < 32400:
                rtts.append(al.RTT_TIMEOUT if (s % 25 == 0) else 900)  # 4% loss, 90ms
            else:
                rtts.append(450)
        wh = al.compute_sliding_worst_hour(secs, rtts)
        self.assertIsNotNone(wh)
        self.assertEqual(wh["window_hms"], "23:30–00:30")
        self.assertAlmostEqual(wh["loss_pct"], 15.0, places=1)

        # Dec-24-like intra-city collapse: 3 clean targets (0% loss) + cs2_frankfurt (12% loss, 105ms) in same DE corridor!
        # Untrimmed aggregate MUST include cs2_frankfurt (mean = 3.0%, NOT trimmed to 0.0%), and DE corridor summary MUST surface cs2_frankfurt as worst!
        def _mk_tr(tid: str, corr: str, loss_pct: float, rtt_ms: float) -> dict:
            buckets = [{"sec": 28800 + m * 60, "sent": 60, "loss_pct": loss_pct, "p95": rtt_ms, "med": rtt_ms} for m in range(60)]
            return {
                "id": tid,
                "label_ar": tid,
                "layer": "eu_final",
                "corridor": corr,
                "loss_pct": loss_pct,
                "peak_loss_pct": loss_pct,
                "peak_med_ms": rtt_ms,
                "offpeak_loss_pct": 0.0,
                "offpeak_med_ms": 40.0,
                "worst_peak_hour": {"loss_pct": loss_pct, "window_hms": "20:00–21:00", "p95_ms": rtt_ms},
                "buckets": buckets,
            }

        trs = {
            "eu_ovh_france": _mk_tr("eu_ovh_france", "fr_paris", 0.0, 45.0),
            "eu_frankfurt": _mk_tr("eu_frankfurt", "de_frankfurt", 0.0, 68.0),
            "eu_hetzner_de": _mk_tr("eu_hetzner_de", "de_frankfurt", 0.0, 72.0),
            "cs2_frankfurt": _mk_tr("cs2_frankfurt", "de_frankfurt", 12.0, 105.0),
        }
        agg = al.compute_aggregate_eu_worst_hour(trs)
        self.assertIsNotNone(agg)
        self.assertAlmostEqual(agg["loss_pct"], 3.0, places=2)  # untrimmed (0+0+0+12)/4 = 3.0%!
        self.assertEqual(agg["worst_target_id"], "cs2_frankfurt")
        self.assertAlmostEqual(agg["worst_target_loss_pct"], 12.0, places=1)

        csum = al.compute_corridor_summary(trs)
        by_code = {c["code"]: c for c in csum}
        self.assertEqual(by_code["DE"]["worst_target_id"], "cs2_frankfurt")
        self.assertAlmostEqual(by_code["DE"]["worst_headline_loss_pct"], 12.0, places=1)
        self.assertEqual([m["id"] for m in by_code["DE"]["members"]][0], "cs2_frankfurt")

        # Verify v1.2.0 config.json target matrix & corridors
        cfg = al.load_config(APP_DIR / "config.json")
        self.assertEqual(cfg.get("version"), "1.2.0")
        enabled = [t for t in cfg["targets"] if t.get("enabled", True)]
        self.assertEqual(len(enabled), 14)
        by_id = {t["id"]: t for t in cfg["targets"]}
        self.assertTrue(by_id["cs2_paris"]["enabled"])
        self.assertEqual(by_id["cs2_paris"]["corridor"], "fr_paris")
        self.assertTrue(by_id["cs2_amsterdam"]["enabled"])
        self.assertEqual(by_id["cs2_amsterdam"]["corridor"], "nl_amsterdam")
        self.assertFalse(by_id["eu_orange_riot"]["enabled"])
        self.assertTrue(by_id["eu_ovh_france"]["enabled"])

    def test_descriptive_live_corridor_strip_worst_member_and_zero_learner(self) -> None:
        """Pure descriptive 60s corridor strip picks worst member per corridor (no baseline/verdict), flags DOWN, zero HTML/JSON leak."""
        cmap = dict(we.DEFAULT_CORRIDOR_MAP)
        t_es1 = pm.TargetState("eu_madrid", "Madrid", "208.76.222.30", "eu_final", False)
        t_fr1 = pm.TargetState("eu_ovh_france", "OVH FR", "141.95.207.211", "eu_final", False)
        t_de1 = pm.TargetState("eu_frankfurt", "Vultr DE", "108.61.210.117", "eu_final", False)
        t_de2 = pm.TargetState("cs2_frankfurt", "CS2 DE", "155.133.226.68", "eu_final", False)
        t_nl1 = pm.TargetState("eu_amsterdam", "AMS NL", "108.61.198.102", "eu_final", False)
        t_uk1 = pm.TargetState("cs2_london", "CS2 UK", "162.254.196.66", "eu_final", False)

        # Feed 25 samples: ES clean (38ms, 0%), FR warn (45ms, 4%), DE split (eu_frankfurt 0% / 68ms vs cs2_frankfurt 16% / 105ms!), UK clean (60ms, 0%)
        for s in range(25):
            ep = 2000.0 + s
            t_es1.record("2026-12-24 22:00:00.000", icmp_win32.PingResult("OK", 38.0, 52, "208.76.222.30"), epoch_s=ep)
            t_fr1.record(
                "2026-12-24 22:00:00.000",
                icmp_win32.PingResult("TIMEOUT", None, None, None) if s == 0 else icmp_win32.PingResult("OK", 45.0, 52, "141.95.207.211"),
                epoch_s=ep,
            )
            t_de1.record("2026-12-24 22:00:00.000", icmp_win32.PingResult("OK", 68.0, 52, "108.61.210.117"), epoch_s=ep)
            t_de2.record(
                "2026-12-24 22:00:00.000",
                icmp_win32.PingResult("TIMEOUT", None, None, None) if s < 4 else icmp_win32.PingResult("OK", 105.0, 52, "155.133.226.68"),
                epoch_s=ep,
            )
            t_nl1.record("2026-12-24 22:00:00.000", icmp_win32.PingResult("TIMEOUT", None, None, None), epoch_s=ep)
            t_uk1.record("2026-12-24 22:00:00.000", icmp_win32.PingResult("OK", 60.0, 52, "162.254.196.66"), epoch_s=ep)

        items = pm.compute_live_corridor_strip(
            [t_es1, t_fr1, t_de1, t_de2, t_nl1, t_uk1],
            cmap,
            unreachable_corridors=["nl_amsterdam"],
        )
        self.assertEqual([i["code"] for i in items], ["ES", "FR", "DE", "NL", "UK"])
        by_code = {i["code"]: i for i in items}
        self.assertEqual(by_code["ES"]["status"], "OK")
        self.assertEqual(by_code["FR"]["status"], "WARN")
        self.assertEqual(by_code["DE"]["status"], "BAD")
        self.assertEqual(by_code["DE"]["worst_target_id"], "cs2_frankfurt")
        self.assertAlmostEqual(by_code["DE"]["loss_pct"], 16.0, places=1)
        self.assertEqual(by_code["NL"]["status"], "DOWN")
        self.assertEqual(by_code["UK"]["status"], "OK")

        plain_strip = pm.format_corridor_strip(items, use_ansi=False)
        self.assertIn("ES 38ms", plain_strip)
        self.assertIn("DE 105ms 16% (cs2_frankfurt)", plain_strip)
        self.assertIn("NL DOWN!", plain_strip)
        ansi_strip = pm.format_corridor_strip(items, use_ansi=True)
        self.assertIn("\x1b[1m\x1b[31mDE 105ms 16% (cs2_frankfurt)\x1b[0m", ansi_strip)
        self.assertIn("\x1b[32mES 38ms\x1b[0m", ansi_strip)

    def test_auto_clear_window_60_and_manual_r_reset_display_counters(self) -> None:
        """clear_window_60 drops old-IP 60s ghosting while keeping TOT; reset_display_counters zeros display but preserves session totals."""
        ts = pm.TargetState("eu_frankfurt", "EU Frankfurt", "108.61.210.117", "eu_final", False)
        # Old IP: 20 bad probes (115ms + 4 timeouts = 20% loss)
        for s in range(1000, 1020):
            if s < 1004:
                pr = icmp_win32.PingResult(status="TIMEOUT", rtt_ms=None, ttl=None, reply_ip=None)
            else:
                pr = icmp_win32.PingResult(status="OK", rtt_ms=115.0, ttl=52, reply_ip="108.61.210.117")
            ts.record(f"2026-12-20 22:00:{s - 1000:02d}.000", pr, epoch_s=float(s))

        # 1) Auto-clear on WAN recovery / IP change: clears window_60 ONLY, keeps TOT untouched!
        ts.clear_window_60()
        for s in range(1030, 1035):  # 5 clean new-IP probes at 45ms
            pr = icmp_win32.PingResult(status="OK", rtt_ms=45.0, ttl=53, reply_ip="108.61.210.117")
            ts.record(f"2026-12-20 22:00:{s - 1000:02d}.000", pr, epoch_s=float(s))

        # Even with old masked blackout secs (1020..1028), fresh unmasked 60s window shows pure 45ms / 0.0% immediately!
        snap_auto = ts.snapshot(masked_secs=set(range(1020, 1028)))
        self.assertAlmostEqual(snap_auto["w_avg"], 45.0, places=1)
        self.assertAlmostEqual(snap_auto["w_max"], 45.0, places=1)
        self.assertEqual(snap_auto["w_loss_pct"], 0.0)
        # Session TOT still reflects all 25 probes (4 timeouts / 25 = 16%)
        self.assertEqual(snap_auto["sent"], 25)
        self.assertAlmostEqual(snap_auto["total_loss_pct"], 16.0, places=1)

        # 2) Manual [R] Reset View: zeros live display counters while keeping raw TargetState.sent/timeouts intact!
        ts.reset_display_counters(now_s=1035.0)
        snap_zero = ts.snapshot(masked_secs=set(range(1020, 1028)))
        self.assertEqual(snap_zero["sent"], 0)
        self.assertEqual(snap_zero["timeouts"], 0)
        self.assertEqual(snap_zero["total_loss_pct"], 0.0)
        self.assertIsNone(snap_zero["w_avg"])
        # True cumulative counters remain untouched for session_end metadata!
        self.assertEqual(ts.sent, 25)
        self.assertEqual(ts.timeouts, 4)

        # Feed 2 new clean probes after [R] -> display shows 2 sent / 0.0% TOT, true total is 27
        for s in range(1036, 1038):
            pr = icmp_win32.PingResult(status="OK", rtt_ms=44.0, ttl=53, reply_ip="108.61.210.117")
            ts.record(f"2026-12-20 22:00:{s - 1000:02d}.000", pr, epoch_s=float(s))
        snap_post_r = ts.snapshot(masked_secs=set(range(1020, 1028)))
        self.assertEqual(snap_post_r["sent"], 2)
        self.assertEqual(snap_post_r["total_loss_pct"], 0.0)
        self.assertAlmostEqual(snap_post_r["w_avg"], 44.0, places=1)
        self.assertEqual(ts.sent, 27)

        # 3) Verify Option 3 dashboard rendering: pre-[R] shows TOT LOSS & no View Reset bar; post-[R] shows View Reset bar & VIEW LOSS!
        with tempfile.TemporaryDirectory() as td:
            csv_w = pm.DailyCsvWriter(Path(td))
            try:
                buf_pre = io.StringIO()
                with mock.patch("sys.stdout", buf_pre):
                    pm.render_dashboard(
                        start_mono=100.0,
                        participant={"wilaya": "06-Bejaia", "speed_tier": "600M", "ftth_plan": "Idoom Fibre", "connection_type": "Ethernet"},
                        anti_sleep_active=True,
                        states=[ts],
                        csv_writer=csv_w,
                        cf_state={"ip": "197.114.x.x", "colo": "ALG", "loc": "DZ", "updated": "23:25:18"},
                        cf_lock=threading.Lock(),
                        route_state={},
                        route_lock=threading.Lock(),
                        alerts=collections.deque(),
                        alerts_lock=threading.Lock(),
                        use_ansi=False,
                        lang="en",
                    )
                out_pre = buf_pre.getvalue()
                self.assertIn("TOT LOSS", out_pre)
                self.assertNotIn("VIEW LOSS", out_pre)
                self.assertNotIn("View Reset:", out_pre)

                buf_post = io.StringIO()
                with mock.patch("sys.stdout", buf_post), mock.patch("ping_monitor.time.monotonic", return_value=2061.0):
                    pm.render_dashboard(
                        start_mono=238.0,  # 00:30:23 session uptime
                        participant={"wilaya": "06-Bejaia", "speed_tier": "600M", "ftth_plan": "Idoom Fibre", "connection_type": "Ethernet"},
                        anti_sleep_active=True,
                        states=[ts],
                        csv_writer=csv_w,
                        cf_state={"ip": "197.114.x.x", "colo": "ALG", "loc": "DZ", "updated": "23:25:18"},
                        cf_lock=threading.Lock(),
                        route_state={},
                        route_lock=threading.Lock(),
                        alerts=collections.deque(),
                        alerts_lock=threading.Lock(),
                        use_ansi=False,
                        lang="en",
                        view_reset_mono=2000.0,  # 00:01:01 since [R]
                        view_reset_hms="23:25:16",
                    )
                out_post = buf_post.getvalue()
                self.assertIn("Uptime: 00:30:23", out_post)
                self.assertIn("View Reset: 00:01:01 (since 23:25:16 via [R] — CSV log holds full session)", out_post)
                self.assertIn("VIEW LOSS", out_post)
                self.assertNotIn("TOT LOSS", out_post)
            finally:
                csv_w.close()


if __name__ == "__main__":
    unittest.main()
