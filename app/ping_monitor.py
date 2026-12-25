"""FTTH Algeria Second-by-Second Multi-Target Ping Monitor (v1.0).

Logs staggered 1 Hz ICMP probes across local, domestic, and European targets using
native Windows iphlpapi.dll (IcmpSendEcho), with automatic gateway detection,
privacy-safe IP masking, strict 69-wilaya profile validation (Law 26-06 / Decree 26-206),
monotonic scheduling, Cloudflare ts= clock-drift logging, cross-restart TTL/IP-hash state,
crash-safe CSV writes, sleep/clock-gap detection, single-instance protection, periodic
Cloudflare colo/IP trace, and periodic + TTL-triggered 2-probe rDNS route snapshots.
"""

from __future__ import annotations

import argparse
import collections
import csv
import ctypes
import hashlib
import http.client
import json
import math
import os
import re
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence, Set, Tuple

if os.name == "nt":
    import msvcrt
else:
    msvcrt = None  # type: ignore[assignment]

_APP_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _APP_DIR.parent if _APP_DIR.name.lower() == "app" else _APP_DIR
if str(_APP_DIR) not in sys.path:
    sys.path.insert(0, str(_APP_DIR))

from icmp_win32 import (  # noqa: E402
    REMOTE_ICMP_STATUSES,
    PingResult,
    SingleInstanceGuard,
    SystemAwakeGuard,
    Win32IcmpClient,
    detect_default_gateway,
    mask_ipv4,
    quick_trace,
)

try:
    import peak_alert as _peak_alert_mod  # noqa: E402
except Exception:
    _peak_alert_mod = None

try:
    import wan_events as _wan_events_mod  # noqa: E402
except Exception:
    _wan_events_mod = None

APP_VERSION = "1.2.0"


def _peak_alert_pref_path(root_dir: Path) -> Path:
    app_sub = root_dir / "app"
    return (app_sub / ".peak_alert") if app_sub.is_dir() else (root_dir / ".peak_alert")


def load_peak_alert_pref(root_dir: Path) -> bool:
    """Return True if user opted in to Beta Peak Sound Alert (default: False / OFF)."""
    p = _peak_alert_pref_path(root_dir)
    if p.exists():
        try:
            return p.read_text(encoding="utf-8", errors="ignore").strip().lower() in ("1", "on", "true", "yes")
        except OSError:
            pass
    return False


def save_peak_alert_pref(root_dir: Path, enabled: bool) -> None:
    p = _peak_alert_pref_path(root_dir)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("1\n" if enabled else "0\n", encoding="utf-8")
    except OSError:
        pass


def sanitize_peak_alert_choice(raw: str) -> Optional[bool]:
    low = _normalize_digits(raw).strip().lower()
    if low in ("1", "off", "no", "n", "non", "disable", "desactiver"):
        return False
    if low in ("2", "on", "yes", "y", "o", "oui", "enable", "activer"):
        return True
    return None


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


UI_TEXT: Dict[str, Dict[str, str]] = {
    "en": {
        "setup_title": "  Quick Setup (optional - anonymous)",
        "setup_edit_title": "  Profile Settings (optional - anonymous)",
        "setup_first_hint": "  [Enter] Skip   [B] Back   [0] Menu",
        "setup_edit_hint": "  [Enter] Keep current   [B] Back   [0] Cancel",
        "setup_skip_hint": "  [Enter] Skip   [B] Back   [0] Menu",
        "q_wilaya": "{n} Wilaya (01-69, ex: 16, 31, 06){cur} : ",
        "q_wilaya_err": "   Enter a wilaya code (01-69), Enter to {act}, or 0 for Menu.",
        "q_tier_hdr": "{n} FTTH Speed{cur} :",
        "q_tier_prompt": "   Choice [1-9] : ",
        "q_tier_err": "   Choose a number [1-9], Enter to {act}, or B=back.",
        "q_plan": "{n} FTTH Offer : [1] Idoom Fibre   [2] Idoom Fibre Gamers{cur} : ",
        "q_plan_err": "   Choose [1] Idoom Fibre, [2] Idoom Fibre Gamers, Enter to {act}, or B=back.",
        "q_conn": "{n} Connection : [1] Ethernet (recommended)  [2] Wi-Fi{cur} : ",
        "q_conn_err": "   Choose [1] Ethernet, [2] Wi-Fi, Enter to {act}, or B=back.",
        "q_alert": "{n} Peak Sound Alert [Beta] : [1] OFF (default)  [2] ON{cur} : ",
        "q_alert_err": "   Choose [1] OFF, [2] ON, Enter to {act}, or B=back.",
        "cur_fmt": " [current: {v}]",
        "act_skip": "skip",
        "act_keep": "keep",
        "val_unset": "Not set",
        "setup_saved": "\nSaved -> Wilaya: {wilaya} | Speed: {tier} | Offer: {plan} | Link: {conn} | Alert: {alert}\n",
        "setup_skipped": "\nSetup skipped.",
        "setup_cancelled": "\nReturned to menu (no changes saved).",
        "dash_title": "=== FTTH-DZ PEAK MONITOR v{ver} - SECOND-BY-SECOND LOGGER ===",
        "vpn_warn": "[!] WARNING: VPN or Cloudflare WARP detected (loc={loc})! Turn it OFF to measure real Algerie Telecom FTTH!",
        "clock_warn": "[!] WARNING: PC clock offset vs Cloudflare is {off:+.1f}s! Sync Windows Time (NTP) for accurate timestamps.",
        "lbl_time": "Local Time",
        "lbl_uptime": "Uptime",
        "lbl_subnet": "Subnet",
        "lbl_cfpop": "CF PoP",
        "lbl_profile": "Profile   ",
        "lbl_tier": "Speed",
        "lbl_plan": "Offer",
        "lbl_link": "Link",
        "lbl_antisleep": "Anti-Sleep",
        "lbl_route": "Route Info",
        "lbl_log": "Active Log",
        "lbl_write": "Disk Write",
        "lbl_alert": "Sound Alert [Beta]",
        "lbl_corr_strip": "Corridors (60s worst)",
        "lbl_wan": "WAN Events",
        "wan_blackout_warn": "[!] ALL-WAN BLACKOUT, LOCAL LINK OK ({s}s) — monitoring recovery...",
        "wan_outage_warn": "[!] WAN OUTAGE ACTIVE, LOCAL LINK OK ({s}s > 45s) — availability loss!",
        "intl_outage_warn": "[!] INTERNATIONAL OUTAGE: Domestic OK, all EU targets unreachable!",
        "corridor_down_warn": "[!] CORRIDOR UNREACHABLE: {corrs}",
        "alert_start_msg": "Peak Sound Alert [Beta]: PEAK HOURS STARTED!",
        "alert_end_msg": "Peak Sound Alert [Beta]: PEAK HOURS ENDED (EU clean)!",
        "alert_toggled_on": "Peak Sound Alert [Beta] turned ON.",
        "alert_toggled_off": "Peak Sound Alert [Beta] turned OFF.",
        "alert_test_msg": "Playing Peak-END test sound...",
        "view_reset_msg": "Display view reset (raw CSV log untouched).",
        "st_checking": "checking...",
        "st_tracing": "tracing...",
        "st_init": "initializing...",
        "st_sleep_on": "ON",
        "st_sleep_off": "OFF",
        "st_ok_ago": "OK ({s}s)",
        "st_stale": "STALE({s}s)",
        "col_target": "TARGET",
        "col_ip": "IP",
        "col_last": "LAST",
        "col_avg": "60s AVG",
        "col_max": "60s MAX",
        "col_wloss": "60s LOSS",
        "col_tloss": "TOT LOSS",
        "col_vloss": "VIEW LOSS",
        "view_reset_bar": "View Reset: {dur} (since {hms} via [R] — CSV log holds full session)",
        "col_ttl": "TTL",
        "hop_note": "* = Transit router hop (reference only)",
        "alerts_hdr": "Recent Route/System Alerts:",
        "ctrlc_hint": "[A] Sound Alert ON/OFF  |  [T] Test Sound  |  [R] Reset View  |  [Ctrl+C] Stop & Save",
        "already_1": "\n[!] FTTH-DZ Peak Monitor is ALREADY running in another window!",
        "already_2": "    Running two instances at once can distort your ping measurements.",
        "already_3": "    To view graphs or export while it runs, choose [2] or [3] in start_monitor.bat.\n",
        "stopped_ok": "\nStopped cleanly. Log saved to: logs\\{name}",
    },
    "fr": {
        "setup_title": "  Configuration rapide (optionnel - anonyme)",
        "setup_edit_title": "  Parametres du profil (optionnel - anonyme)",
        "setup_first_hint": "  [Entree] Passer   [R] Retour   [0] Menu",
        "setup_edit_hint": "  [Entree] Garder   [R] Retour   [0] Annuler",
        "setup_skip_hint": "  [Entree] Passer   [R] Retour   [0] Menu",
        "q_wilaya": "{n} Wilaya (01-69, ex: 16, 31, 06){cur} : ",
        "q_wilaya_err": "   Saisissez un code wilaya (01-69), Entree pour {act}, ou 0 pour Menu.",
        "q_tier_hdr": "{n} Debit FTTH{cur} :",
        "q_tier_prompt": "   Choix [1-9] : ",
        "q_tier_err": "   Choisissez un numero [1-9], Entree pour {act}, ou R=retour.",
        "q_plan": "{n} Offre FTTH : [1] Idoom Fibre   [2] Idoom Fibre Gamers{cur} : ",
        "q_plan_err": "   Choisissez [1] Idoom Fibre, [2] Idoom Fibre Gamers, Entree pour {act}, ou R=retour.",
        "q_conn": "{n} Connexion : [1] Ethernet (recommande)  [2] Wi-Fi{cur} : ",
        "q_conn_err": "   Choisissez [1] Ethernet, [2] Wi-Fi, Entree pour {act}, ou R=retour.",
        "q_alert": "{n} Alerte Sonore Pic [Beta] : [1] OFF (defaut)  [2] ON{cur} : ",
        "q_alert_err": "   Choisissez [1] OFF, [2] ON, Entree pour {act}, ou R=retour.",
        "cur_fmt": " [actuel : {v}]",
        "act_skip": "passer",
        "act_keep": "garder",
        "val_unset": "Non defini",
        "setup_saved": "\nEnregistre -> Wilaya : {wilaya} | Debit : {tier} | Offre : {plan} | Lien : {conn} | Alerte : {alert}\n",
        "setup_skipped": "\nConfiguration ignoree.",
        "setup_cancelled": "\nRetour au menu (aucune modification enregistree).",
        "dash_title": "=== FTTH-DZ PEAK MONITOR v{ver} - SUIVI SECONDE PAR SECONDE ===",
        "vpn_warn": "[!] ATTENTION : VPN ou Cloudflare WARP detecte (loc={loc}) ! Desactivez-le pour mesurer votre vraie ligne FTTH Algerie Telecom !",
        "clock_warn": "[!] ATTENTION : Decalage horloge PC vs Cloudflare de {off:+.1f}s ! Synchronisez l'heure Windows.",
        "lbl_time": "Heure     ",
        "lbl_uptime": "Duree",
        "lbl_subnet": "Reseau",
        "lbl_cfpop": "PoP CF",
        "lbl_profile": "Profil    ",
        "lbl_tier": "Debit",
        "lbl_plan": "Offre",
        "lbl_link": "Lien",
        "lbl_antisleep": "Anti-Veille",
        "lbl_route": "Route     ",
        "lbl_log": "Journal   ",
        "lbl_write": "Ecriture",
        "lbl_alert": "Alerte Sonore [Beta]",
        "lbl_corr_strip": "Corridors (pire 60s)",
        "lbl_wan": "Evenements WAN",
        "wan_blackout_warn": "[!] COUPURE WAN GLOBALE, LIEN LOCAL OK ({s}s) — reprise en cours...",
        "wan_outage_warn": "[!] PANNE WAN ACTIVE, LIEN LOCAL OK ({s}s > 45s) — perte de disponibilite !",
        "intl_outage_warn": "[!] PANNE INTERNATIONALE : Local OK, toutes cibles EU injoignables !",
        "corridor_down_warn": "[!] CORRIDOR INJOIGNABLE : {corrs}",
        "alert_start_msg": "Alerte Sonore [Beta] : DEBUT DE LA PERIODE DE PIC !",
        "alert_end_msg": "Alerte Sonore [Beta] : FIN DE PIC (retour normal EU) !",
        "alert_toggled_on": "Alerte Sonore [Beta] ACTIVEE (ON).",
        "alert_toggled_off": "Alerte Sonore [Beta] DESACTIVEE (OFF).",
        "alert_test_msg": "Test du son FIN DE PIC...",
        "view_reset_msg": "Affichage reinitialise (journal CSV brut conserve).",
        "st_checking": "verification...",
        "st_tracing": "analyse...",
        "st_init": "initialisation...",
        "st_sleep_on": "ACTIF",
        "st_sleep_off": "INACTIF",
        "st_ok_ago": "OK ({s}s)",
        "st_stale": "FIGE({s}s)",
        "col_target": "CIBLE",
        "col_ip": "IP",
        "col_last": "DERNIER",
        "col_avg": "MOY 60s",
        "col_max": "MAX 60s",
        "col_wloss": "PERTE 60s",
        "col_tloss": "PERTE TOT",
        "col_vloss": "PERTE VUE",
        "view_reset_bar": "Vue reinit.: {dur} (depuis {hms} via [R] — journal CSV complet conserve)",
        "col_ttl": "TTL",
        "hop_note": "* = Saut routeur (reference uniquement)",
        "alerts_hdr": "Alertes recentes (route / systeme) :",
        "ctrlc_hint": "[A] Alerte Sonore ON/OFF  |  [T] Tester Son  |  [R] Reinit. Affichage  |  [Ctrl+C] Arreter",
        "already_1": "\n[!] FTTH-DZ Peak Monitor est DEJA en cours d'execution dans une autre fenetre !",
        "already_2": "    Lancer deux instances en meme temps peut fausser les mesures de ping.",
        "already_3": "    Pour voir le rapport ou exporter pendant le suivi, choisissez [2] ou [3] dans start_monitor.bat.\n",
        "stopped_ok": "\nArret propre. Journal enregistre dans : logs\\{name}",
    },
}

CSV_HEADER = [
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

# Official 69 Algerian Wilayas (Law 26-06 & Presidential Decree 26-206, JORADP No. 40)
WILAYAS_DZ = {
    "01": "Adrar", "02": "Chlef", "03": "Laghouat", "04": "Oum El Bouaghi", "05": "Batna",
    "06": "Bejaia", "07": "Biskra", "08": "Bechar", "09": "Blida", "10": "Bouira",
    "11": "Tamanrasset", "12": "Tebessa", "13": "Tlemcen", "14": "Tiaret", "15": "Tizi Ouzou",
    "16": "Alger", "17": "Djelfa", "18": "Jijel", "19": "Setif", "20": "Saida",
    "21": "Skikda", "22": "Sidi Bel Abbes", "23": "Annaba", "24": "Guelma", "25": "Constantine",
    "26": "Medea", "27": "Mostaganem", "28": "M'Sila", "29": "Mascara", "30": "Ouargla",
    "31": "Oran", "32": "El Bayadh", "33": "Illizi", "34": "Bordj Bou Arreridj", "35": "Boumerdes",
    "36": "El Tarf", "37": "Tindouf", "38": "Tissemsilt", "39": "El Oued", "40": "Khenchela",
    "41": "Souk Ahras", "42": "Tipaza", "43": "Mila", "44": "Ain Defla", "45": "Naama",
    "46": "Ain Temouchent", "47": "Ghardaia", "48": "Relizane", "49": "Timimoun", "50": "Bordj Badji Mokhtar",
    "51": "Ouled Djellal", "52": "Beni Abbes", "53": "In Salah", "54": "In Guezzam", "55": "Touggourt",
    "56": "Djanet", "57": "El M'Ghair", "58": "El Meniaa",
    "59": "Aflou", "60": "Barika", "61": "El Kantara", "62": "Bir El Ater", "63": "El Aricha",
    "64": "Ksar Chellala", "65": "Ain Ouessara", "66": "Messaad", "67": "Ksar El Boukhari",
    "68": "Bou Saada", "69": "El Abiodh Sidi Cheikh",
}

_WILAYA_NAME_MAP = {name.lower(): f"{code}-{name}" for code, name in WILAYAS_DZ.items()}
_WILAYA_NAME_MAP["ain oussera"] = "65-Ain Ouessara"
_WILAYA_NAME_MAP["aïn oussera"] = "65-Ain Ouessara"
_WILAYA_NAME_MAP["aïn ouessara"] = "65-Ain Ouessara"
_WILAYA_VALID_SET = {f"{code}-{name}" for code, name in WILAYAS_DZ.items()}
_DIGIT_TRANS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")


def _normalize_digits(raw: str) -> str:
    """Convert Arabic-Indic and Extended Arabic-Indic digits to ASCII 0-9."""
    return (raw or "").translate(_DIGIT_TRANS)


def format_local_ts(wall_ts: float) -> Tuple[str, str, int]:
    """Return (YYYY-MM-DD, YYYY-MM-DD HH:MM:SS.fff, epoch_ms)."""
    dt = datetime.fromtimestamp(wall_ts)
    ms = int(dt.microsecond // 1000)
    day_str = dt.strftime("%Y-%m-%d")
    ts_str = f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{ms:03d}"
    epoch_ms = int(round(wall_ts * 1000))
    return day_str, ts_str, epoch_ms


def enable_windows_ansi() -> bool:
    """Enable ANSI VT100 escape sequences on Windows 10/11 consoles."""
    if os.name != "nt" or not sys.stdout.isatty():
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
            return True
    except Exception:
        return False
    return False


def sanitize_wilaya(raw: str) -> str:
    """Strictly validate wilaya against all 69 official Algerian wilayas (prevents free-text PII leaks)."""
    s = _normalize_digits(raw).strip()
    if not s:
        return "Unspecified"
    if s in _WILAYA_VALID_SET:
        return s
    if s.isdigit():
        code = s.zfill(2)
        if code in WILAYAS_DZ:
            return f"{code}-{WILAYAS_DZ[code]}"
    low = s.lower()
    if low in _WILAYA_NAME_MAP:
        return _WILAYA_NAME_MAP[low]
    # Check leading "06-..." or "06 ..."
    m = re.match(r"^(\d{1,2})\b", s)
    if m:
        code = m.group(1).zfill(2)
        if code in WILAYAS_DZ:
            return f"{code}-{WILAYAS_DZ[code]}"
    return "Unspecified"


SPEED_TIER_CHOICES: Dict[str, str] = {
    "1": "15M",
    "2": "20M",
    "3": "60M",
    "4": "120M",
    "5": "240M",
    "6": "480M",
    "7": "600M",
    "8": "1G",
    "9": "1.5G",
}


def sanitize_speed_tier(raw: str) -> str:
    """Normalize speed tier to a short bounded token (max 12 safe chars)."""
    s = re.sub(r"[^A-Za-z0-9.]+", "", _normalize_digits(raw).strip())[:12]
    return s if s else "Unspecified"


def sanitize_ftth_plan(raw: str) -> str:
    """Restrict FTTH offer type to Idoom Fibre, Idoom Fibre Gamers, or Unspecified."""
    low = _normalize_digits(raw).strip().lower()
    if low in ("1", "normal", "standard", "classic", "classique", "idoom", "idoom fibre", "idoom fiber"):
        return "Idoom Fibre"
    if low in ("2", "gamer", "gamers", "fibre gamer", "fibre gamers", "idoom fibre gamer", "idoom fibre gamers", "gaming"):
        return "Idoom Fibre Gamers"
    return "Unspecified"


def sanitize_connection_type(raw: str) -> str:
    """Restrict connection type to Ethernet, Wi-Fi, or Unspecified."""
    low = _normalize_digits(raw).strip().lower()
    if low in ("1", "lan", "ethernet", "cable"):
        return "Ethernet"
    if low in ("2", "wifi", "wi-fi", "wireless"):
        return "Wi-Fi"
    return "Unspecified"


class _SetupBackToLang(Exception):
    """Raised when the user presses Back on step 1 during first-run onboarding."""


def load_or_setup_participant(
    root_dir: Path,
    force_setup: bool,
    interactive: bool,
    lang: str = "en",
    first_run: bool = False,
    use_ansi: bool = False,
) -> Optional[Dict[str, str]]:
    """Load participant.json or run a 10-second optional setup with Back/Cancel support.

    Returns None when the user cancels/goes back to the main menu (no file overwritten).
    Raises _SetupBackToLang when first_run=True and the user presses Back on step 1.
    """
    tr = UI_TEXT.get(lang, UI_TEXT["en"])
    profile_path = root_dir / "participant.json"
    existing: Optional[Dict[str, str]] = None
    if profile_path.exists():
        try:
            data = json.loads(profile_path.read_text(encoding="utf-8-sig"))
            if isinstance(data, dict):
                existing = {
                    "wilaya": sanitize_wilaya(str(data.get("wilaya", ""))),
                    "speed_tier": sanitize_speed_tier(str(data.get("speed_tier", ""))),
                    "ftth_plan": sanitize_ftth_plan(str(data.get("ftth_plan", ""))),
                    "connection_type": sanitize_connection_type(str(data.get("connection_type", ""))),
                }
        except (OSError, json.JSONDecodeError):
            existing = None

    if existing is not None and not force_setup:
        return existing

    default_profile = {
        "wilaya": "Unspecified",
        "speed_tier": "Unspecified",
        "ftth_plan": "Unspecified",
        "connection_type": "Unspecified",
    }
    if not interactive:
        return existing if existing is not None else default_profile

    RST = "\x1b[0m" if use_ansi else ""
    BOLD = "\x1b[1m" if use_ansi else ""
    DIM = "\x1b[90m" if use_ansi else ""
    CYAN = "\x1b[96m" if use_ansi else ""
    GREEN = "\x1b[92m" if use_ansi else ""
    YELLOW = "\x1b[93m" if use_ansi else ""

    base = existing if existing is not None else default_profile
    wilaya = base["wilaya"]
    speed_tier = base["speed_tier"]
    ftth_plan = base["ftth_plan"]
    conn_type = base["connection_type"]
    existing_alert = load_peak_alert_pref(root_dir)
    alert_enabled = existing_alert if (force_setup and existing is not None) else False
    is_edit = force_setup and existing is not None

    def _cur_and_act(val: str) -> Tuple[str, str]:
        if is_edit and val != "Unspecified":
            return f"{GREEN}{tr['cur_fmt'].format(v=val)}{RST}", tr["act_keep"]
        return "", tr["act_skip"]

    hdr_title = tr["setup_edit_title"] if is_edit else tr["setup_title"]
    hdr_hint = tr["setup_first_hint"] if first_run else (tr["setup_edit_hint"] if is_edit else tr["setup_skip_hint"])
    rule = f"{DIM}{'=' * 72}{RST}"
    print(f"\n{rule}")
    print(f"{BOLD}{CYAN}{hdr_title}{RST}")
    print(f"{DIM}{hdr_hint}{RST}")
    print(f"{rule}\n")
    try:
        step = 0
        while step < 5:
            if step == 0:
                cur_s, act_s = _cur_and_act(base["wilaya"])
                n_lbl = f"{BOLD}{CYAN}1){RST}"
                raw = input(tr["q_wilaya"].format(n=n_lbl, cur=cur_s)).strip()
                low = _normalize_digits(raw).strip().lower()
                if low in ("b", "back", "r", "retour"):
                    if first_run:
                        raise _SetupBackToLang()
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if low in ("0", "q", "quit", "cancel", "menu", "exit"):
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if not raw:
                    wilaya = base["wilaya"] if is_edit else "Unspecified"
                    step = 1
                    continue
                cand = sanitize_wilaya(raw)
                if cand != "Unspecified":
                    wilaya = cand
                    step = 1
                else:
                    print(f"{YELLOW}{tr['q_wilaya_err'].format(act=act_s)}{RST}")

            elif step == 1:
                cur_s, act_s = _cur_and_act(base["speed_tier"])
                n_lbl = f"{BOLD}{CYAN}2){RST}"
                print(tr["q_tier_hdr"].format(n=n_lbl, cur=cur_s))
                row1 = "   ".join(f"{BOLD}[{k}]{RST} {SPEED_TIER_CHOICES[k]:<4}" for k in ("1", "2", "3", "4", "5"))
                row2 = "   ".join(f"{BOLD}[{k}]{RST} {SPEED_TIER_CHOICES[k]:<4}" for k in ("6", "7", "8", "9"))
                print(f"   {row1.rstrip()}")
                print(f"   {row2.rstrip()}")
                raw = input(tr["q_tier_prompt"]).strip()
                low = _normalize_digits(raw).strip().lower()
                if low in ("0", "q", "quit", "cancel", "menu", "exit"):
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if low in ("b", "back", "r", "retour"):
                    step = 0
                    continue
                if not raw:
                    speed_tier = base["speed_tier"] if is_edit else "Unspecified"
                    step = 2
                    continue
                if low in SPEED_TIER_CHOICES:
                    speed_tier = SPEED_TIER_CHOICES[low]
                    step = 2
                else:
                    print(f"{YELLOW}{tr['q_tier_err'].format(act=act_s)}{RST}")

            elif step == 2:
                cur_s, act_s = _cur_and_act(base["ftth_plan"])
                n_lbl = f"{BOLD}{CYAN}3){RST}"
                raw = input(tr["q_plan"].format(n=n_lbl, cur=cur_s)).strip()
                low = _normalize_digits(raw).strip().lower()
                if low in ("0", "q", "quit", "cancel", "menu", "exit"):
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if low in ("b", "back", "r", "retour"):
                    step = 1
                    continue
                if not raw:
                    ftth_plan = base["ftth_plan"] if is_edit else "Unspecified"
                    step = 3
                    continue
                cand = sanitize_ftth_plan(raw)
                if cand != "Unspecified":
                    ftth_plan = cand
                    step = 3
                else:
                    print(f"{YELLOW}{tr['q_plan_err'].format(act=act_s)}{RST}")

            elif step == 3:
                cur_s, act_s = _cur_and_act(base["connection_type"])
                n_lbl = f"{BOLD}{CYAN}4){RST}"
                raw = input(tr["q_conn"].format(n=n_lbl, cur=cur_s)).strip()
                low = _normalize_digits(raw).strip().lower()
                if low in ("0", "q", "quit", "cancel", "menu", "exit"):
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if low in ("b", "back", "r", "retour"):
                    step = 2
                    continue
                if not raw:
                    conn_type = base["connection_type"] if is_edit else "Unspecified"
                    step = 4
                    continue
                cand = sanitize_connection_type(raw)
                if cand != "Unspecified":
                    conn_type = cand
                    step = 4
                else:
                    print(f"{YELLOW}{tr['q_conn_err'].format(act=act_s)}{RST}")

            elif step == 4:
                cur_lbl = "ON" if existing_alert else "OFF"
                cur_s = f"{GREEN}{tr['cur_fmt'].format(v=cur_lbl)}{RST}" if is_edit else ""
                act_s = tr["act_keep"] if is_edit else tr["act_skip"]
                n_lbl = f"{BOLD}{CYAN}5){RST}"
                raw = input(tr["q_alert"].format(n=n_lbl, cur=cur_s)).strip()
                low = _normalize_digits(raw).strip().lower()
                if low in ("0", "q", "quit", "cancel", "menu", "exit"):
                    print(f"{DIM}{tr['setup_cancelled']}{RST}")
                    return None
                if low in ("b", "back", "r", "retour"):
                    step = 3
                    continue
                if not raw:
                    alert_enabled = existing_alert if is_edit else False
                    step = 5
                    continue
                cand_a = sanitize_peak_alert_choice(raw)
                if cand_a is not None:
                    alert_enabled = cand_a
                    step = 5
                else:
                    print(f"{YELLOW}{tr['q_alert_err'].format(act=act_s)}{RST}")

        profile = {
            "wilaya": wilaya,
            "speed_tier": speed_tier,
            "ftth_plan": ftth_plan,
            "connection_type": conn_type,
        }
        profile_path.write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        save_peak_alert_pref(root_dir, alert_enabled)
        def _disp(v: str) -> str:
            return tr["val_unset"] if v == "Unspecified" else v
        alert_txt = "ON" if alert_enabled else "OFF"
        print(
            f"{GREEN}{tr['setup_saved'].format(wilaya=_disp(wilaya), tier=_disp(speed_tier), plan=_disp(ftth_plan), conn=_disp(conn_type), alert=alert_txt)}{RST}",
            end="",
        )
        if first_run and sys.stdin.isatty():
            time.sleep(0.8)
        return profile
    except (EOFError, KeyboardInterrupt):
        print(f"{DIM}{tr['setup_cancelled'] if force_setup else tr['setup_skipped']}{RST}")
        return None if force_setup else default_profile


class DailyCsvWriter:
    """Thread-safe, crash-resilient, immediately-flushed daily rotating CSV logger."""

    def __init__(self, logs_dir: Path) -> None:
        self._logs_dir = logs_dir
        self._logs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._current_day: Optional[str] = None
        self._file = None
        self._writer = None
        self.current_path: Optional[Path] = None
        self.last_write_mono: float = 0.0
        self.write_errors: int = 0
        self.last_error: str = ""

    def _close_unlocked(self) -> None:
        if self._file is not None:
            try:
                self._file.flush()
                self._file.close()
            except OSError:
                pass
            self._file = None
            self._writer = None

    def _ensure_file(self, day_str: str) -> None:
        if self._current_day == day_str and self._file is not None:
            return
        self._close_unlocked()
        path = self._logs_dir / f"ping_{day_str}.csv"
        need_header = (not path.exists()) or path.stat().st_size == 0
        self._file = open(path, mode="a", newline="", encoding="utf-8")
        self._writer = csv.writer(self._file)
        if need_header:
            self._writer.writerow(CSV_HEADER)
            self._file.flush()
        self._current_day = day_str
        self.current_path = path

    def write_row(self, day_str: str, row: List[Any]) -> bool:
        with self._lock:
            for attempt in range(2):
                try:
                    self._ensure_file(day_str)
                    self._writer.writerow(row)
                    self._file.flush()
                    self.last_write_mono = time.monotonic()
                    return True
                except OSError as exc:
                    self._close_unlocked()
                    if attempt == 1:
                        self.write_errors += 1
                        self.last_error = str(exc)
                        return False
                    time.sleep(0.05)
        return False

    def health_snapshot(self) -> Tuple[Optional[float], int, str]:
        with self._lock:
            age = (time.monotonic() - self.last_write_mono) if self.last_write_mono > 0 else None
            return age, self.write_errors, self.last_error

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()


class DailyMetaWriter:
    """Thread-safe daily rotating JSONL sidecar logger for colo/IP/TTL/route/gap events."""

    def __init__(self, logs_dir: Path) -> None:
        self._logs_dir = logs_dir
        self._logs_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write_event(self, event_type: str, payload: Dict[str, Any], wall_ts: Optional[float] = None) -> None:
        ts = time.time() if wall_ts is None else wall_ts
        day_str, ts_str, epoch_ms = format_local_ts(ts)
        record = {
            "timestamp_local": ts_str,
            "epoch_ms": epoch_ms,
            "event_type": event_type,
            **payload,
        }
        path = self._logs_dir / f"meta_{day_str}.jsonl"
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            try:
                with open(path, mode="a", encoding="utf-8") as f:
                    f.write(line + "\n")
                    f.flush()
            except OSError:
                pass


class PersistedMonitorState:
    """Privacy-safe local cross-restart state (last TTLs + salted hash of public IP, never exported)."""

    def __init__(self, state_path: Path) -> None:
        self._path = state_path
        self._lock = threading.Lock()
        self._salt: str = ""
        self._last_ip_hash: Optional[str] = None
        self._last_colo: Optional[str] = None
        self._last_ttls: Dict[str, int] = {}
        self._load()

    def _load(self) -> None:
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._salt = str(data.get("salt") or "")
                    ip_h = data.get("last_ip_hash")
                    self._last_ip_hash = str(ip_h) if ip_h else None
                    colo = data.get("last_colo")
                    self._last_colo = str(colo) if colo else None
                    ttls = data.get("last_ttls")
                    if isinstance(ttls, dict):
                        for k, v in ttls.items():
                            try:
                                self._last_ttls[str(k)] = int(v)
                            except (TypeError, ValueError):
                                pass
            except (OSError, json.JSONDecodeError):
                pass
        if not self._salt:
            self._salt = secrets.token_hex(16)

    def _save_unlocked(self) -> None:
        payload = {
            "salt": self._salt,
            "last_ip_hash": self._last_ip_hash,
            "last_colo": self._last_colo,
            "last_ttls": self._last_ttls,
            "updated_epoch_ms": int(round(time.time() * 1000)),
        }
        tmp = self._path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            os.replace(tmp, self._path)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def get_last_ttl(self, target_id: str) -> Optional[int]:
        with self._lock:
            return self._last_ttls.get(target_id)

    def update_ttl(self, target_id: str, ttl: int) -> None:
        with self._lock:
            if self._last_ttls.get(target_id) == ttl:
                return
            self._last_ttls[target_id] = int(ttl)
            self._save_unlocked()

    def hash_ip(self, raw_ip: str) -> str:
        digest = hashlib.sha256(f"{self._salt}:{raw_ip}".encode("utf-8")).hexdigest()
        return digest[:16]

    def check_and_update_cf(self, raw_ip: str, colo: str) -> Tuple[bool, bool, str]:
        """Return (ip_changed_across_restart, colo_changed_across_restart, ip_hash)."""
        with self._lock:
            ip_h = self.hash_ip(raw_ip) if raw_ip and raw_ip != "?" else ""
            ip_changed = bool(self._last_ip_hash and ip_h and ip_h != self._last_ip_hash)
            colo_changed = bool(self._last_colo and colo and colo != "?" and colo != self._last_colo)
            changed = False
            if ip_h and ip_h != self._last_ip_hash:
                self._last_ip_hash = ip_h
                changed = True
            if colo and colo != "?" and colo != self._last_colo:
                self._last_colo = colo
                changed = True
            if changed:
                self._save_unlocked()
            return ip_changed, colo_changed, ip_h


@dataclass
class TargetState:
    target_id: str
    label: str
    ip: str
    layer: str
    is_router_hop: bool
    persisted_ttl: Optional[int] = None
    sent: int = 0
    ok: int = 0
    timeouts: int = 0
    remote_errors: int = 0
    local_errors: int = 0
    last_status: str = "INIT"
    last_rtt_ms: Optional[float] = None
    last_ttl: Optional[int] = None
    last_ts: str = ""
    # Store tuples of (sec_int, status_cat: "OK"|"TIMEOUT"|"REMOTE_ERR"|"ERR", rtt_ms)
    window_60: Deque[Tuple[int, str, Optional[float]]] = field(default_factory=lambda: collections.deque(maxlen=60))
    # Bounded set of failed second timestamps for non-mutating WAN blackout mask intersection
    failed_secs: Set[int] = field(default_factory=set)
    # Display-only baseline offsets for manual [R] Reset View (keeps true session totals intact for meta/CSV)
    disp_sent_base: int = 0
    disp_timeouts_base: int = 0
    disp_remote_base: int = 0
    disp_local_base: int = 0
    disp_reset_sec: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def clear_window_60(self) -> None:
        """Clear only the 60s rolling display window (e.g., on WAN recovery / IP change); keeps TOT counters intact."""
        with self.lock:
            self.window_60.clear()

    def reset_display_counters(self, now_s: Optional[float] = None) -> None:
        """Zero live display counters via baseline offset; keeps true session totals & CSV/meta untouched."""
        sec_int = int(now_s if now_s is not None else time.time())
        with self.lock:
            self.window_60.clear()
            self.disp_sent_base = self.sent
            self.disp_timeouts_base = self.timeouts
            self.disp_remote_base = self.remote_errors
            self.disp_local_base = self.local_errors
            self.disp_reset_sec = sec_int

    def record(self, ts_str: str, result: PingResult, epoch_s: Optional[float] = None) -> Optional[Tuple[int, int, bool]]:
        """Update stats; return (old_ttl, new_ttl, across_restart) if TTL changed."""
        ttl_change: Optional[Tuple[int, int, bool]] = None
        sec_int = int(epoch_s if epoch_s is not None else time.time())
        with self.lock:
            self.sent += 1
            self.last_status = result.status
            self.last_ts = ts_str
            if result.status == "OK":
                self.ok += 1
                self.last_rtt_ms = result.rtt_ms
                if result.ttl is not None:
                    if self.last_ttl is not None and result.ttl != self.last_ttl:
                        ttl_change = (self.last_ttl, result.ttl, False)
                    elif self.last_ttl is None and self.persisted_ttl is not None and result.ttl != self.persisted_ttl:
                        ttl_change = (self.persisted_ttl, result.ttl, True)
                    self.last_ttl = result.ttl
                self.window_60.append((sec_int, "OK", result.rtt_ms))
            elif result.status == "TIMEOUT":
                self.timeouts += 1
                self.last_rtt_ms = None
                self.window_60.append((sec_int, "TIMEOUT", None))
                if len(self.failed_secs) < 25000:
                    self.failed_secs.add(sec_int)
            elif result.status in REMOTE_ICMP_STATUSES:
                self.remote_errors += 1
                self.last_rtt_ms = None
                self.window_60.append((sec_int, "REMOTE_ERR", None))
                if len(self.failed_secs) < 25000:
                    self.failed_secs.add(sec_int)
            else:
                self.local_errors += 1
                self.last_rtt_ms = None
                self.window_60.append((sec_int, "ERR", None))
        return ttl_change

    def snapshot(self, masked_secs: Optional[Set[int]] = None) -> Dict[str, Any]:
        with self.lock:
            mask = masked_secs or set()
            w = list(self.window_60)
            w_eff = [(s, cat, r) for s, cat, r in w if s not in mask]
            w_has_masked = len(w_eff) != len(w)
            w_rtts = [r for _, cat, r in w_eff if cat == "OK" and r is not None]
            w_to = sum(1 for _, cat, _ in w_eff if cat in ("TIMEOUT", "REMOTE_ERR"))
            w_err = sum(1 for _, cat, _ in w_eff if cat == "ERR")
            w_net = len(w_eff) - w_err
            # Show clean 60s loss only when >= 20 valid unmasked seconds exist after masking (otherwise None -> "--")
            w_loss_pct: Optional[float]
            if w_net >= 20:
                w_loss_pct = (w_to / w_net) * 100.0
            elif (not w_has_masked) and w_net > 0:
                # Fresh/warmup window with no masked blackout inside it: display normal rolling loss
                w_loss_pct = (w_to / w_net) * 100.0
            else:
                w_loss_pct = None
            w_avg = (sum(w_rtts) / len(w_rtts)) if w_rtts else None
            w_max = max(w_rtts) if w_rtts else None

            d_sent = max(0, self.sent - self.disp_sent_base)
            d_to = max(0, self.timeouts - self.disp_timeouts_base)
            d_rem = max(0, self.remote_errors - self.disp_remote_base)
            d_loc = max(0, self.local_errors - self.disp_local_base)
            tot_net_raw = max(0, d_sent - d_loc)
            tot_lost_raw = d_to + d_rem
            raw_total_loss_pct = (tot_lost_raw / tot_net_raw * 100.0) if tot_net_raw > 0 else 0.0

            if mask:
                eff_failed = (
                    {x for x in self.failed_secs if x > self.disp_reset_sec}
                    if self.disp_reset_sec > 0
                    else self.failed_secs
                )
                masked_lost = min(tot_lost_raw, len(eff_failed.intersection(mask)))
            else:
                masked_lost = 0
            clean_lost = max(0, tot_lost_raw - masked_lost)
            clean_net = max(0, tot_net_raw - masked_lost)
            total_loss_pct = (clean_lost / clean_net * 100.0) if clean_net > 0 else 0.0
            return {
                "target_id": self.target_id,
                "label": self.label,
                "ip": self.ip,
                "is_router_hop": self.is_router_hop,
                "sent": d_sent,
                "timeouts": d_to,
                "remote_errors": d_rem,
                "local_errors": d_loc,
                "total_loss_pct": total_loss_pct,
                "raw_total_loss_pct": raw_total_loss_pct,
                "last_status": self.last_status,
                "last_rtt_ms": self.last_rtt_ms,
                "last_ttl": self.last_ttl,
                "w_to": w_to,
                "w_err": w_err,
                "w_valid": w_net,
                "w_loss_pct": w_loss_pct,
                "w_avg": w_avg,
                "w_max": w_max,
            }


def fetch_cloudflare_trace(timeout_s: float = 4.0) -> Optional[Dict[str, str]]:
    """Fetch public IP, Cloudflare PoP (colo), loc, ts, and warp from 1.1.1.1/cdn-cgi/trace."""
    req = urllib.request.Request(
        "https://1.1.1.1/cdn-cgi/trace",
        headers={"User-Agent": f"FTTH-DZ-PeakMonitor/{APP_VERSION}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        data: Dict[str, str] = {}
        for line in raw.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
        return data
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError):
        return None


def resolve_target_ip(target: Dict[str, Any]) -> Tuple[Optional[str], bool]:
    """Resolve target IP; supports 'auto' for Win32 gateway discovery. Returns (ip_or_none, was_auto)."""
    ip = str(target.get("ip", "")).strip()
    host = str(target.get("host", "")).strip()
    if ip.lower() == "auto" or host.lower() == "auto":
        gw = detect_default_gateway("1.1.1.1")
        return gw, True
    if ip:
        return ip, False
    try:
        return socket.gethostbyname(host), False
    except OSError:
        return None, False


class RouteSnapshotController:
    """Rate-limited background route-snapshot coordinator (startup, 30-min periodic, colo/IP/TTL shifts)."""

    def __init__(
        self,
        probe_targets: List[Tuple[str, str]],
        meta_writer: DailyMetaWriter,
        route_state: Dict[str, Any],
        route_lock: threading.Lock,
        min_gap_s: float = 600.0,
        min_force_gap_s: float = 60.0,
    ) -> None:
        self._probe_targets = probe_targets
        self._meta_writer = meta_writer
        self._route_state = route_state
        self._route_lock = route_lock
        self._min_gap_s = min_gap_s
        self._min_force_gap_s = min_force_gap_s
        self._run_lock = threading.Lock()
        self._last_run_mono: float = -1e9

    def trigger_async(self, reason: str, force: bool = False) -> None:
        now_m = time.monotonic()
        gap = self._min_force_gap_s if force else self._min_gap_s
        if (now_m - self._last_run_mono) < gap:
            return
        th = threading.Thread(
            target=self.run_once,
            name=f"route-{reason}",
            args=(reason, force),
            daemon=True,
        )
        th.start()

    def run_once(self, reason: str, force: bool = False) -> None:
        if not self._run_lock.acquire(blocking=False):
            return
        try:
            now_m = time.monotonic()
            gap = self._min_force_gap_s if force else self._min_gap_s
            if reason != "startup" and (now_m - self._last_run_mono) < gap:
                return
            self._last_run_mono = now_m

            traces: Dict[str, List[Dict[str, Any]]] = {}
            hop2_ip: Optional[str] = None
            hop3_ip: Optional[str] = None
            carriers: List[str] = []

            for tid, ip in self._probe_targets:
                try:
                    hops = quick_trace(ip, max_hops=16, timeout_ms=350, probes_per_hop=2, resolve_rdns=True)
                except OSError:
                    hops = []
                traces[tid] = hops
                for h in hops:
                    if h["hop"] == 2 and h["ip"] != "*" and hop2_ip is None:
                        hop2_ip = h["ip"]
                    if h["hop"] == 3 and h["ip"] != "*" and hop3_ip is None:
                        hop3_ip = h["ip"]
                    if h.get("carrier") and h["carrier"] not in carriers:
                        carriers.append(h["carrier"])

            self._meta_writer.write_event(
                "route_snapshot",
                {
                    "reason": reason,
                    "hop2_ip": hop2_ip,
                    "hop3_ip": hop3_ip,
                    "detected_transits": carriers,
                    "traces": traces,
                },
            )
            with self._route_lock:
                self._route_state["hop2_ip"] = hop2_ip or "unknown"
                self._route_state["transits"] = carriers
        finally:
            self._run_lock.release()


def worker_loop(
    target_state: TargetState,
    offset_s: float,
    interval_s: float,
    timeout_ms: int,
    payload_bytes: int,
    base_mono: float,
    session_id: str,
    session_start_mono: float,
    csv_writer: DailyCsvWriter,
    meta_writer: DailyMetaWriter,
    route_ctrl: Optional[RouteSnapshotController],
    persisted_state: Optional[PersistedMonitorState],
    alerts: Deque[str],
    alerts_lock: threading.Lock,
    stop_event: threading.Event,
    alert_detector: Any = None,
    wan_tracker: Any = None,
    cf_wake_event: Optional[threading.Event] = None,
) -> None:
    """Dedicated per-target 1 Hz ping thread scheduled strictly on time.monotonic() with bounded catch-up."""
    tick_index = 0
    anchor_mono = base_mono
    max_wait_s = max(2.0 * interval_s, 2.0)
    with Win32IcmpClient(payload_bytes=payload_bytes) as client:
        while not stop_event.is_set():
            scheduled_mono = anchor_mono + tick_index * interval_s + offset_s
            now_mono = time.monotonic()
            wait_s = scheduled_mono - now_mono
            if wait_s > 0:
                if stop_event.wait(min(wait_s, max_wait_s)):
                    break
                # If wait_s exceeded cap (should not happen under normal intervals), re-anchor cleanly
                if wait_s > max_wait_s:
                    anchor_mono = time.monotonic() - offset_s
                    tick_index = 0
            elif wait_s < -(2.0 * interval_s):
                # Re-anchor cleanly after sleep/resume or long stall — never burst stale ticks
                anchor_mono = now_mono - offset_s
                tick_index = 0
            elif wait_s < -interval_s:
                tick_index += 1

            send_mono = time.monotonic()
            send_ts = time.time()
            day_str, ts_str, epoch_ms = format_local_ts(send_ts)
            mono_rel = f"{max(0.0, send_mono - session_start_mono):.3f}"
            try:
                result = client.ping(target_state.ip, timeout_ms=timeout_ms)
            except OSError as exc:
                result = PingResult(status="OS_ERROR", rtt_ms=None, ttl=None, reply_ip="", error_code=getattr(exc, "winerror", -1) or -1)

            rtt_cell = "" if result.rtt_ms is None else f"{result.rtt_ms:.2f}".rstrip("0").rstrip(".")
            ttl_cell = "" if result.ttl is None else str(result.ttl)

            csv_writer.write_row(
                day_str,
                [
                    ts_str,
                    epoch_ms,
                    target_state.target_id,
                    target_state.ip,
                    result.status,
                    rtt_cell,
                    ttl_cell,
                    result.reply_ip,
                    session_id,
                    mono_rel,
                ],
            )

            ttl_change = target_state.record(ts_str, result, epoch_s=send_ts)
            if wan_tracker is not None:
                try:
                    closed_wan_ev = wan_tracker.ingest(
                        target_state.target_id,
                        send_ts,
                        result.status == "OK",
                        mono_s=send_mono,
                    )
                    if closed_wan_ev is not None:
                        meta_writer.write_event(
                            "wan_blackout",
                            {
                                "session_id": session_id,
                                "kind": closed_wan_ev["kind"],
                                "duration_s": closed_wan_ev["duration_s"],
                                "home_ont_ok": closed_wan_ev["home_ont_ok"],
                                "home_ont_ok_ratio": closed_wan_ev.get("home_ont_ok_ratio"),
                            },
                            wall_ts=send_ts,
                        )
                        kind_lbl = (
                            f"All-WAN blackout, local link OK ({closed_wan_ev['duration_s']}s)"
                            if closed_wan_ev["kind"] == "WAN_RECONNECT"
                            else f"WAN OUTAGE, local link OK ({closed_wan_ev['duration_s']}s)"
                        )
                        with alerts_lock:
                            alerts.append(f"[{ts_str[11:19]}] {kind_lbl}")
                        if cf_wake_event is not None:
                            cf_wake_event.set()
                except Exception:
                    pass
            if alert_detector is not None:
                try:
                    alert_detector.ingest(send_ts, target_state.target_id, result.status, result.rtt_ms)
                except Exception:
                    pass
            if result.status == "OK" and result.ttl is not None and persisted_state is not None:
                persisted_state.update_ttl(target_state.target_id, result.ttl)
            if ttl_change is not None:
                old_ttl, new_ttl, across_restart = ttl_change
                meta_writer.write_event(
                    "ttl_change",
                    {
                        "session_id": session_id,
                        "target_id": target_state.target_id,
                        "ip": target_state.ip,
                        "old_ttl": old_ttl,
                        "new_ttl": new_ttl,
                        "across_restart": across_restart,
                    },
                    wall_ts=send_ts,
                )
                suffix = " (across restart)" if across_restart else ""
                with alerts_lock:
                    alerts.append(f"[{ts_str[11:19]}] TTL shift on {target_state.target_id}: {old_ttl} -> {new_ttl}{suffix}")
                if route_ctrl is not None:
                    route_ctrl.trigger_async(f"ttl_shift_{target_state.target_id}", force=False)

            tick_index += 1


def clock_gap_loop(
    meta_writer: DailyMetaWriter,
    alerts: Deque[str],
    alerts_lock: threading.Lock,
    stop_event: threading.Event,
) -> None:
    """Detect system sleep/resume or wall-clock jumps and log explicit gap markers."""
    prev_wall = time.time()
    prev_mono = time.monotonic()
    while not stop_event.wait(2.0):
        now_wall = time.time()
        now_mono = time.monotonic()
        d_wall = now_wall - prev_wall
        d_mono = now_mono - prev_mono
        drift = abs(d_wall - d_mono)
        # Sleep/hibernate freezes or jumps both; NTP step moves wall_clock only.
        if drift > 3.0 or d_wall > 10.0 or d_mono > 10.0:
            _, ts_str, _ = format_local_ts(now_wall)
            meta_writer.write_event(
                "sleep_or_clock_gap",
                {
                    "wall_delta_s": round(d_wall, 2),
                    "mono_delta_s": round(d_mono, 2),
                    "drift_s": round(drift, 2),
                },
                wall_ts=now_wall,
            )
            with alerts_lock:
                alerts.append(f"[{ts_str[11:19]}] Sleep/clock gap detected (wall={d_wall:.1f}s, mono={d_mono:.1f}s)")
        prev_wall = now_wall
        prev_mono = now_mono


def cf_trace_loop(
    interval_s: float,
    mask_public_ip: bool,
    session_id: str,
    meta_writer: DailyMetaWriter,
    cf_state: Dict[str, Any],
    cf_lock: threading.Lock,
    route_ctrl: Optional[RouteSnapshotController],
    persisted_state: Optional[PersistedMonitorState],
    alerts: Deque[str],
    alerts_lock: threading.Lock,
    stop_event: threading.Event,
    cf_wake_event: Optional[threading.Event] = None,
    states: Optional[List[TargetState]] = None,
    route_state: Optional[Dict[str, Any]] = None,
    route_lock: Optional[threading.Lock] = None,
) -> None:
    """Periodically poll Cloudflare cdn-cgi/trace for ALG <-> ORN shifts, IP changes, clock drift, and VPN/WARP."""
    last_colo: Optional[str] = None
    last_raw_ip: Optional[str] = None
    last_logged_ip: Optional[str] = None
    first_check = True
    last_poll_mono: float = -1e9

    while not stop_event.is_set():
        last_poll_mono = time.monotonic()
        t_before = time.time()
        data = fetch_cloudflare_trace(timeout_s=4.0)
        t_after = time.time()
        now = 0.5 * (t_before + t_after)
        _, ts_str, _ = format_local_ts(now)
        if data:
            colo = data.get("colo", "?")
            raw_ip = data.get("ip", "?")
            loc = data.get("loc", "?")
            warp = data.get("warp", "off")
            vpn_or_warp = (warp.lower() != "off") or (loc.upper() not in ("DZ", "?"))
            logged_ip = mask_ipv4(raw_ip, keep_octets=2) if mask_public_ip else raw_ip

            cf_ts: Optional[float] = None
            clock_offset_s: Optional[float] = None
            raw_cf_ts = data.get("ts")
            if raw_cf_ts:
                try:
                    cf_ts = float(raw_cf_ts)
                    clock_offset_s = round(now - cf_ts, 3)
                except ValueError:
                    cf_ts = None
                    clock_offset_s = None

            colo_changed = last_colo is not None and colo != last_colo
            ip_changed = last_raw_ip is not None and raw_ip != last_raw_ip
            ip_changed_restart = False
            colo_changed_restart = False
            ip_hash = ""
            if persisted_state is not None:
                r_ip_chg, r_colo_chg, ip_hash = persisted_state.check_and_update_cf(raw_ip, colo)
                if first_check:
                    ip_changed_restart = r_ip_chg
                    colo_changed_restart = r_colo_chg
                    if ip_changed_restart:
                        ip_changed = True
                    if colo_changed_restart:
                        colo_changed = True
            first_check = False

            meta_writer.write_event(
                "cf_trace",
                {
                    "session_id": session_id,
                    "ip": logged_ip,
                    "ip_masked": mask_public_ip,
                    "ip_hash": ip_hash,
                    "colo": colo,
                    "loc": loc,
                    "warp": warp,
                    "vpn_or_warp_detected": vpn_or_warp,
                    "colo_changed": colo_changed,
                    "ip_changed": ip_changed,
                    "ip_changed_across_restart": ip_changed_restart,
                    "colo_changed_across_restart": colo_changed_restart,
                    "prev_colo": last_colo,
                    "prev_ip": last_logged_ip,
                    "cf_ts": cf_ts,
                    "clock_offset_s": clock_offset_s,
                },
                wall_ts=now,
            )

            with cf_lock:
                cf_state["ip"] = logged_ip
                cf_state["colo"] = colo
                cf_state["loc"] = loc
                cf_state["warp"] = warp
                cf_state["vpn_or_warp"] = vpn_or_warp
                cf_state["clock_offset_s"] = clock_offset_s
                cf_state["updated"] = ts_str[11:19]

            if colo_changed:
                suffix = " (across restart)" if colo_changed_restart else ""
                with alerts_lock:
                    alerts.append(f"[{ts_str[11:19]}] Cloudflare PoP shifted: {last_colo or '?'} -> {colo}{suffix}")
            if ip_changed:
                suffix = " (across restart)" if ip_changed_restart else ""
                with alerts_lock:
                    alerts.append(f"[{ts_str[11:19]}] Public IP changed ({last_logged_ip or '?'} -> {logged_ip}){suffix}")
                if not ip_changed_restart:
                    if states is not None:
                        for st_item in states:
                            if st_item.layer != "control":
                                st_item.clear_window_60()
                    if route_state is not None and route_lock is not None:
                        with route_lock:
                            route_state.pop("hop2_ip", None)
                            route_state.pop("transits", None)
            if clock_offset_s is not None and abs(clock_offset_s) > 15.0:
                with alerts_lock:
                    alerts.append(f"[{ts_str[11:19]}] PC clock drift vs Cloudflare: {clock_offset_s:+.1f}s")
            if (colo_changed or ip_changed) and route_ctrl is not None:
                route_ctrl.trigger_async("colo_or_ip_change", force=True)

            last_colo = colo
            last_raw_ip = raw_ip
            last_logged_ip = logged_ip
        else:
            meta_writer.write_event(
                "cf_trace_error",
                {"session_id": session_id, "error": "unreachable_or_timeout"},
                wall_ts=now,
            )

        # Wait up to interval_s, or wake early (~3s after WAN recovery, rate-limited >= 15s)
        wait_deadline = time.monotonic() + interval_s
        while not stop_event.is_set():
            rem = wait_deadline - time.monotonic()
            if rem <= 0:
                break
            if cf_wake_event is not None and cf_wake_event.is_set():
                cf_wake_event.clear()
                if (time.monotonic() - last_poll_mono) >= 15.0:
                    if stop_event.wait(3.0):
                        return
                    break
            if stop_event.wait(min(1.0, rem)):
                return


def periodic_route_loop(
    interval_s: float,
    route_ctrl: RouteSnapshotController,
    stop_event: threading.Event,
) -> None:
    """Refresh multi-probe rDNS route snapshot at startup and every interval_s (default 30 min)."""
    route_ctrl.run_once("startup", force=True)
    while not stop_event.wait(interval_s):
        route_ctrl.run_once("periodic_30m", force=True)


_CORRIDOR_DISPLAY_ORDER: Tuple[Tuple[str, str], ...] = (
    ("es_madrid", "ES"),
    ("fr_paris", "FR"),
    ("de_frankfurt", "DE"),
    ("nl_amsterdam", "NL"),
    ("uk_london", "UK"),
)


def compute_live_corridor_strip(
    states: Sequence[TargetState],
    corridor_map: Dict[str, str],
    wan_tracker: Any = None,
    dead_targets: Sequence[str] = (),
    unreachable_corridors: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """Purely descriptive 60s per-corridor summary showing each corridor's worst active member (no baseline/verdict)."""
    dead_set = set(dead_targets)
    unreach_set = set(unreachable_corridors)
    by_corr: Dict[str, List[Dict[str, Any]]] = {}
    for st in states:
        if st.layer != "eu_final" or st.target_id in dead_set:
            continue
        corr = corridor_map.get(st.target_id)
        if not corr:
            continue
        t_mask = wan_tracker.get_masked_secs(st.target_id) if wan_tracker is not None else None
        snap = st.snapshot(masked_secs=t_mask)
        if snap["w_loss_pct"] is None and snap["w_avg"] is None:
            continue
        by_corr.setdefault(corr, []).append({
            "target_id": st.target_id,
            "loss_pct": float(snap["w_loss_pct"] or 0.0),
            "avg_ms": snap["w_avg"],
        })

    items: List[Dict[str, Any]] = []
    for corr, code in _CORRIDOR_DISPLAY_ORDER:
        if corr in unreach_set:
            items.append({
                "corridor": corr,
                "code": code,
                "status": "DOWN",
                "loss_pct": 100.0,
                "avg_ms": None,
                "worst_target_id": None,
                "member_count": len(by_corr.get(corr, ())),
            })
            continue
        members = by_corr.get(corr)
        if not members:
            continue
        worst = max(members, key=lambda m: (m["loss_pct"], float(m["avg_ms"] or 0.0)))
        loss = worst["loss_pct"]
        status = "BAD" if loss >= 5.0 else ("WARN" if loss >= 2.0 else "OK")
        items.append({
            "corridor": corr,
            "code": code,
            "status": status,
            "loss_pct": round(loss, 1),
            "avg_ms": round(float(worst["avg_ms"]), 0) if worst["avg_ms"] is not None else None,
            "worst_target_id": worst["target_id"],
            "member_count": len(members),
        })
    return items


def format_corridor_strip(corridor_items: Sequence[Dict[str, Any]], use_ansi: bool = False) -> str:
    """Format purely descriptive 60s worst-member corridor strip (ES | FR | DE | NL | UK)."""
    if not corridor_items:
        return ""
    RST = "\x1b[0m" if use_ansi else ""
    BOLD = "\x1b[1m" if use_ansi else ""
    GREEN = "\x1b[32m" if use_ansi else ""
    YELLOW = "\x1b[33m" if use_ansi else ""
    RED = "\x1b[31m" if use_ansi else ""

    parts: List[str] = []
    for item in corridor_items:
        code = str(item.get("code", "?"))
        st = str(item.get("status", "OK"))
        avg_ms = item.get("avg_ms")
        loss = float(item.get("loss_pct") or 0.0)
        worst_id = item.get("worst_target_id")
        mcnt = int(item.get("member_count") or 0)

        if st == "DOWN":
            txt = f"{code} DOWN!"
        else:
            segs: List[str] = [code]
            if avg_ms is not None:
                segs.append(f"{float(avg_ms):.0f}ms")
            if loss >= 1.0:
                segs.append(f"{loss:.0f}%")
            if mcnt >= 2 and loss >= 2.0 and worst_id:
                segs.append(f"({worst_id})")
            txt = " ".join(segs)

        if st in ("BAD", "DOWN"):
            parts.append(f"{BOLD}{RED}{txt}{RST}")
        elif st == "WARN":
            parts.append(f"{YELLOW}{txt}{RST}")
        else:
            parts.append(f"{GREEN}{txt}{RST}")
    return " | ".join(parts)


def render_dashboard(
    start_mono: float,
    participant: Dict[str, str],
    anti_sleep_active: bool,
    states: List[TargetState],
    csv_writer: DailyCsvWriter,
    cf_state: Dict[str, Any],
    cf_lock: threading.Lock,
    route_state: Dict[str, Any],
    route_lock: threading.Lock,
    alerts: Deque[str],
    alerts_lock: threading.Lock,
    use_ansi: bool,
    lang: str = "en",
    alert_detector: Any = None,
    alert_enabled: bool = False,
    wan_tracker: Any = None,
    corridor_map: Optional[Dict[str, str]] = None,
    wan_disp_offset: Optional[Dict[str, int]] = None,
    view_reset_mono: Optional[float] = None,
    view_reset_hms: Optional[str] = None,
) -> None:
    """Render clean live 1 Hz console summary."""
    tr = UI_TEXT.get(lang, UI_TEXT["en"])
    now_dt = datetime.now()
    uptime_s = max(0, int(time.monotonic() - start_mono))
    h, rem = divmod(uptime_s, 3600)
    m, s = divmod(rem, 60)

    with cf_lock:
        pub_ip = cf_state.get("ip", tr["st_checking"])
        colo = cf_state.get("colo", "...")
        loc = cf_state.get("loc", "?")
        vpn_or_warp = bool(cf_state.get("vpn_or_warp", False))
        clock_offset_s = cf_state.get("clock_offset_s")
        cf_upd = cf_state.get("updated", "--:--:--")

    with route_lock:
        hop2_ip = route_state.get("hop2_ip", tr["st_tracing"])
        transits = ", ".join(route_state.get("transits", [])) or tr["st_tracing"]

    with alerts_lock:
        recent_alerts = list(alerts)

    write_age, write_errs, _ = csv_writer.health_snapshot()

    RST = "\x1b[0m" if use_ansi else ""
    BOLD = "\x1b[1m" if use_ansi else ""
    CYAN = "\x1b[36m" if use_ansi else ""
    GREEN = "\x1b[32m" if use_ansi else ""
    YELLOW = "\x1b[33m" if use_ansi else ""
    RED = "\x1b[31m" if use_ansi else ""
    DIM = "\x1b[90m" if use_ansi else ""

    sleep_txt = f"{GREEN}{tr['st_sleep_on']}{RST}" if anti_sleep_active else f"{YELLOW}{tr['st_sleep_off']}{RST}"
    if write_errs > 0:
        write_txt = f"{RED}ERR({write_errs}){RST}"
    elif write_age is None:
        write_txt = f"{DIM}init{RST}"
    elif write_age > 5.0:
        write_txt = f"{RED}{tr['st_stale'].format(s=int(write_age))}{RST}"
    else:
        write_txt = f"{GREEN}{tr['st_ok_ago'].format(s=int(write_age))}{RST}"

    wan_snap: Dict[str, Any] = wan_tracker.status_snapshot() if wan_tracker is not None else {}
    dead_targets: Set[str] = set(wan_snap.get("dead_targets", ()))
    unreach_corrs: List[str] = list(wan_snap.get("unreachable_corridors", ()))

    lines: List[str] = []
    lines.append(f"{BOLD}{CYAN}{tr['dash_title'].format(ver=APP_VERSION)}{RST}")
    if vpn_or_warp:
        lines.append(f"{BOLD}{RED}{tr['vpn_warn'].format(loc=loc)}{RST}")
    if isinstance(clock_offset_s, (int, float)) and abs(clock_offset_s) > 15.0:
        lines.append(f"{BOLD}{YELLOW}{tr['clock_warn'].format(off=clock_offset_s)}{RST}")
    w_act = wan_snap.get("active_state", "OK")
    if w_act == "WAN_RECONNECT":
        lines.append(f"{BOLD}{YELLOW}{tr['wan_blackout_warn'].format(s=wan_snap.get('active_duration_s', 0))}{RST}")
    elif w_act == "WAN_OUTAGE":
        lines.append(f"{BOLD}{RED}{tr['wan_outage_warn'].format(s=wan_snap.get('active_duration_s', 0))}{RST}")
    elif w_act == "INTL_OUTAGE":
        lines.append(f"{BOLD}{RED}{tr['intl_outage_warn']}{RST}")
    if unreach_corrs:
        lines.append(f"{BOLD}{RED}{tr['corridor_down_warn'].format(corrs=', '.join(unreach_corrs))}{RST}")
    lines.append(
        f"{tr['lbl_time']}: {BOLD}{now_dt.strftime('%Y-%m-%d %H:%M:%S')}{RST}  |  "
        f"{tr['lbl_uptime']}: {h:02d}:{m:02d}:{s:02d}  |  "
        f"{tr['lbl_subnet']}: {BOLD}{pub_ip}{RST}  |  {tr['lbl_cfpop']}: {BOLD}{CYAN}colo={colo}{RST} {DIM}({cf_upd}){RST}"
    )
    def _disp_p(key: str) -> str:
        val = participant.get(key, "Unspecified")
        return tr["val_unset"] if val == "Unspecified" else val

    lines.append(
        f"{tr['lbl_profile']}: {_disp_p('wilaya')}  |  "
        f"{tr['lbl_tier']}: {_disp_p('speed_tier')} ({_disp_p('ftth_plan')})  |  "
        f"{tr['lbl_link']}: {_disp_p('connection_type')}  |  "
        f"{tr['lbl_antisleep']}: {sleep_txt}"
    )
    lines.append(f"{tr['lbl_route']}: Hop2={BOLD}{hop2_ip}{RST}  |  Transits={DIM}{transits}{RST}")
    csv_name = csv_writer.current_path.name if csv_writer.current_path else tr["st_init"]
    alert_suffix = ""
    if alert_detector is not None:
        if not alert_enabled:
            a_col = f"{DIM}OFF{RST}"
        else:
            a_snap = alert_detector.status_snapshot()
            a_st = str(a_snap.get("state", "INIT"))
            if a_st == "PEAK":
                a_col = f"{BOLD}{RED}ON (PEAK){RST}"
            elif a_st == "PARTIAL":
                a_col = f"{BOLD}{YELLOW}ON (PARTIAL){RST}"
            elif a_st == "OFF_PEAK":
                a_col = f"{BOLD}{GREEN}ON (OFF_PEAK){RST}"
            else:
                rem_s = int(a_snap.get("learning_remaining_s", 0) or 0)
                rem_tag = f" {rem_s}s" if rem_s > 0 else ""
                a_col = f"{YELLOW}ON (LEARNING{rem_tag}){RST}"
        alert_suffix = f"  |  {tr['lbl_alert']}: {a_col}"
    lines.append(f"{tr['lbl_log']}: {DIM}logs\\{csv_name}{RST}  |  {tr['lbl_write']}: {write_txt}{alert_suffix}")
    if corridor_map:
        corr_items = compute_live_corridor_strip(
            states,
            corridor_map,
            wan_tracker=wan_tracker,
            dead_targets=dead_targets,
            unreachable_corridors=unreach_corrs,
        )
        corr_line = format_corridor_strip(corr_items, use_ansi=use_ansi)
        if corr_line:
            lines.append(f"{tr['lbl_corr_strip']}: {corr_line}")

    w_off = wan_disp_offset or {}
    short_cnt = max(0, int(wan_snap.get("short_blackout_count", 0) or 0) - int(w_off.get("short_cnt", 0) or 0))
    short_s = max(0, int(wan_snap.get("short_blackout_total_s", 0) or 0) - int(w_off.get("short_s", 0) or 0))
    outage_cnt = max(0, int(wan_snap.get("wan_outage_count", 0) or 0) - int(w_off.get("outage_cnt", 0) or 0))
    outage_s = max(0, int(wan_snap.get("wan_outage_total_s", 0) or 0) - int(w_off.get("outage_s", 0) or 0))
    if short_cnt > 0 or outage_cnt > 0:
        # Compute raw aggregate EU loss transparently alongside clean loss
        eu_snaps_raw = [st.snapshot() for st in states if st.layer == "eu_final" and st.target_id not in dead_targets]
        raw_eu_pct = (sum(s["raw_total_loss_pct"] for s in eu_snaps_raw) / len(eu_snaps_raw)) if eu_snaps_raw else 0.0
        wan_parts = []
        if short_cnt > 0:
            wan_parts.append(f"{short_cnt} short ({short_s}s masked)")
        if outage_cnt > 0:
            wan_parts.append(f"{RED}{outage_cnt} WAN OUTAGE ({outage_s}s){RST}")
        lines.append(f"{tr['lbl_wan']}: {' | '.join(wan_parts)}  |  {DIM}Raw EU TOT: {raw_eu_pct:.2f}%{RST}")

    if view_reset_mono is not None:
        v_s = max(0, int(time.monotonic() - view_reset_mono))
        vh, vrem = divmod(v_s, 3600)
        vm, vs = divmod(vrem, 60)
        v_dur = f"{vh:02d}:{vm:02d}:{vs:02d}"
        lines.append(f"{YELLOW}{tr['view_reset_bar'].format(dur=v_dur, hms=view_reset_hms or '--:--:--')}{RST}")

    tloss_hdr = tr["col_vloss"] if view_reset_mono is not None else tr["col_tloss"]
    lines.append("-" * 98)
    lines.append(
        f"{tr['col_target']:<18} {tr['col_ip']:<16} {tr['col_last']:>9} {tr['col_avg']:>9} {tr['col_max']:>9} "
        f"{tr['col_wloss']:>11} {tloss_hdr:>10} {tr['col_ttl']:>5}"
    )
    lines.append("-" * 98)

    for st in states:
        t_mask = wan_tracker.get_masked_secs(st.target_id) if (wan_tracker is not None and st.layer != "control") else None
        snap = st.snapshot(masked_secs=t_mask)
        is_dead = st.target_id in dead_targets
        tag = f"{snap['target_id']}{'*' if snap['is_router_hop'] else (' [DEAD]' if is_dead else '')}"

        if snap["last_status"] == "OK" and snap["last_rtt_ms"] is not None:
            rtt = snap["last_rtt_ms"]
            last_str = f"{rtt:.1f}ms" if rtt < 1 else f"{rtt:.0f}ms"
            c_last = GREEN if rtt < 60 else (YELLOW if rtt < 100 else RED)
        elif snap["last_status"] == "INIT":
            last_str = "..."
            c_last = DIM
        else:
            last_str = snap["last_status"][:9]
            c_last = RED

        avg_str = f"{snap['w_avg']:.1f}ms" if snap["w_avg"] is not None else "--"
        max_str = f"{snap['w_max']:.0f}ms" if snap["w_max"] is not None else "--"

        w_loss = snap["w_loss_pct"]
        if w_loss is None:
            c_loss = DIM
            w_loss_str = "--"
        else:
            c_loss = GREEN if w_loss == 0 else (YELLOW if w_loss < 3.0 else RED)
            w_loss_str = f"{w_loss:5.1f}%({snap['w_to']})"

        t_loss = snap["total_loss_pct"]
        c_tloss = GREEN if t_loss == 0 else (YELLOW if t_loss < 2.0 else RED)
        t_loss_str = f"{t_loss:5.2f}%"

        ttl_str = str(snap["last_ttl"]) if snap["last_ttl"] is not None else "--"

        lines.append(
            f"{tag:<18} {snap['ip']:<16} "
            f"{c_last}{last_str:>9}{RST} {avg_str:>9} {max_str:>9} "
            f"{c_loss}{w_loss_str:>11}{RST} {c_tloss}{t_loss_str:>10}{RST} {ttl_str:>5}"
        )

    lines.append("-" * 98)
    lines.append(f"{DIM}{tr['hop_note']}{RST}")
    if recent_alerts:
        lines.append(f"{YELLOW}{tr['alerts_hdr']}{RST}")
        for a in recent_alerts[-4:]:
            lines.append(f"  {YELLOW}{a}{RST}")
    lines.append(f"{DIM}{tr['ctrlc_hint']}{RST}")

    if use_ansi:
        body = "\n".join(f"{line}\x1b[K" for line in lines)
        sys.stdout.write("\x1b[H" + body + "\n\x1b[J")
    else:
        sys.stdout.write("\n".join(lines) + "\n\n")
    sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description="FTTH Algeria Second-by-Second Multi-Target Ping Monitor")
    parser.add_argument("--config", default="config.json", help="Path to config.json")
    parser.add_argument("--duration", type=float, default=0.0, help="Optional duration in seconds (0 = run forever)")
    parser.add_argument("--quiet", action="store_true", help="Minimal console output (no ANSI dashboard)")
    parser.add_argument("--non-interactive", action="store_true", help="Skip first-run setup prompts")
    parser.add_argument("--setup-only", action="store_true", help="Run participant setup wizard and exit")
    parser.add_argument("--first-run", action="store_true", help="First-run onboarding mode (Back on step 1 returns to Language)")
    parser.add_argument("--no-mask", action="store_true", help="Log unmasked public IP (personal debugging only)")
    parser.add_argument("--allow-multiple", action="store_true", help="Bypass single-instance mutex check")
    parser.add_argument("--skip-trace", action="store_true", help="Skip background route_snapshot traceroutes")
    parser.add_argument("--peak-alert", action="store_true", help="Enable Beta Peak Sound Alert chimes")
    parser.add_argument("--lang", choices=("en", "fr"), default="", help="Console language (en or fr)")
    args = parser.parse_args()

    app_dir = _APP_DIR
    root_dir = _ROOT_DIR
    ui_lang = resolve_ui_lang(args.lang, app_dir)
    tr = UI_TEXT.get(ui_lang, UI_TEXT["en"])
    use_ansi = (not args.quiet) and enable_windows_ansi()
    config_path = Path(args.config)
    if not config_path.is_absolute():
        config_path = app_dir / config_path

    if args.setup_only:
        try:
            res = load_or_setup_participant(
                root_dir,
                force_setup=True,
                interactive=True,
                lang=ui_lang,
                first_run=args.first_run,
                use_ansi=use_ansi,
            )
        except _SetupBackToLang:
            return 11
        return 10 if res is None else 0

    guard = SingleInstanceGuard()
    if not args.allow_multiple and not guard.acquire():
        ylw = "\x1b[93m" if use_ansi else ""
        rst = "\x1b[0m" if use_ansi else ""
        print(f"{ylw}{tr['already_1']}{rst}")
        print(tr["already_2"])
        print(tr["already_3"])
        return 2

    try:
        with open(config_path, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)

        interval_s = float(cfg.get("interval_seconds", 1.0))
        timeout_ms = int(cfg.get("timeout_ms", 1000))
        payload_bytes = int(cfg.get("payload_bytes", 32))
        stagger_enabled = bool(cfg.get("stagger_enabled", True))
        cf_interval_s = float(cfg.get("cf_trace_interval_seconds", 300))
        route_interval_s = float(cfg.get("route_snapshot_interval_seconds", 1800))
        mask_public_ip = bool(cfg.get("privacy_mask_public_ip", True)) and (not args.no_mask)

        interactive = (not args.non_interactive) and (not args.quiet) and (args.duration <= 0) and sys.stdin.isatty()
        participant = load_or_setup_participant(
            root_dir,
            force_setup=False,
            interactive=interactive,
            lang=ui_lang,
            use_ansi=use_ansi,
        )
        if participant is None:
            return 10

        logs_dir_cfg = Path(cfg.get("logs_dir", "logs"))
        logs_dir = logs_dir_cfg if logs_dir_cfg.is_absolute() else (root_dir / logs_dir_cfg)

        enabled_targets = [t for t in cfg.get("targets", []) if t.get("enabled", True)]
        if not enabled_targets:
            print("Error: No enabled targets in config.json", file=sys.stderr)
            return 1

        states: List[TargetState] = []
        gateway_auto_ip: Optional[str] = None
        alerts: Deque[str] = collections.deque(maxlen=20)
        alerts_lock = threading.Lock()

        persisted_state = PersistedMonitorState(app_dir / ".last_state.json")

        for t in enabled_targets:
            ip, was_auto = resolve_target_ip(t)
            if ip is None:
                if was_auto:
                    alerts.append("[startup] Could not auto-detect default gateway; skipping home_ont.")
                else:
                    alerts.append(f"[startup] Could not resolve {t['id']}; skipped.")
                continue
            if was_auto:
                gateway_auto_ip = ip
            states.append(
                TargetState(
                    target_id=t["id"],
                    label=t.get("label", t["id"]),
                    ip=ip,
                    layer=t.get("layer", "unknown"),
                    is_router_hop=bool(t.get("is_router_hop", False)),
                    persisted_ttl=persisted_state.get_last_ttl(t["id"]),
                )
            )

        if not states:
            print("Error: No resolvable targets to monitor.", file=sys.stderr)
            return 1

        csv_writer = DailyCsvWriter(logs_dir)
        meta_writer = DailyMetaWriter(logs_dir)
        stop_event = threading.Event()

        def _handle_signal(signum, frame) -> None:
            stop_event.set()

        signal.signal(signal.SIGINT, _handle_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handle_signal)

        session_id = secrets.token_hex(4)
        start_ts = time.time()
        start_mono = time.monotonic()
        # Align monotonic base to next whole second for neat staggering without relying on wall clock later
        frac_s = start_ts - math.floor(start_ts)
        base_mono = start_mono + (1.0 - frac_s if frac_s > 0.05 else 0.0)
        local_dt = datetime.now().astimezone()
        utc_off = local_dt.utcoffset()
        utc_offset_s = int(round(utc_off.total_seconds())) if utc_off is not None else 0
        tz_name = local_dt.tzname() or ""

        meta_writer.write_event(
            "session_start",
            {
                "app_version": APP_VERSION,
                "session_id": session_id,
                "utc_offset_s": utc_offset_s,
                "tz_name": tz_name,
                "participant": participant,
                "privacy_mask_public_ip": mask_public_ip,
                "auto_gateway_ip": gateway_auto_ip,
                "interval_seconds": interval_s,
                "timeout_ms": timeout_ms,
                "payload_bytes": payload_bytes,
                "stagger_enabled": stagger_enabled,
                "targets": [
                    {"id": s.target_id, "ip": s.ip, "layer": s.layer, "is_router_hop": s.is_router_hop}
                    for s in states
                ],
            },
            wall_ts=start_ts,
        )

        cf_state: Dict[str, Any] = {}
        cf_lock = threading.Lock()
        route_state: Dict[str, Any] = {}
        route_lock = threading.Lock()

        trace_probe_targets = [
            (s.target_id, s.ip)
            for s in states
            if s.layer in ("domestic_cdn", "domestic_host", "eu_final")
        ]
        route_ctrl: Optional[RouteSnapshotController] = None
        if not args.skip_trace and trace_probe_targets:
            route_ctrl = RouteSnapshotController(
                probe_targets=trace_probe_targets,
                meta_writer=meta_writer,
                route_state=route_state,
                route_lock=route_lock,
                min_gap_s=600.0,
                min_force_gap_s=60.0,
            )

        cfg_map_local = {t["id"]: t for t in cfg.get("targets", []) if isinstance(t, dict) and t.get("id")}
        corridor_map = (
            _wan_events_mod.get_corridor_map(cfg_map_local)
            if _wan_events_mod is not None
            else {}
        )
        eu_ids = [s.target_id for s in states if s.layer == "eu_final"]
        wan_ids = [s.target_id for s in states if s.layer != "control" and not s.is_router_hop]
        wan_tracker: Any = None
        if _wan_events_mod is not None and wan_ids:
            try:
                wan_tracker = _wan_events_mod.LiveWanTracker(
                    wan_target_ids=wan_ids,
                    eu_target_ids=eu_ids,
                    corridor_map=corridor_map,
                )
            except Exception:
                wan_tracker = None

        cf_wake_event = threading.Event()

        alert_enabled = bool(args.peak_alert) or load_peak_alert_pref(root_dir)
        alert_detector: Any = None
        if _peak_alert_mod is not None:
            try:
                alert_detector = _peak_alert_mod.AdaptivePeakDetector(eu_targets=eu_ids)
                if wan_tracker is not None:
                    alert_detector.attach_wan_tracker(wan_tracker)
                alert_detector.seed_from_logs(logs_dir)
                if alert_enabled:
                    _peak_alert_mod.prewarm_audio()
            except Exception:
                alert_detector = None

        threads: List[threading.Thread] = []
        n_targets = len(states)
        for idx, st in enumerate(states):
            offset_s = (idx / n_targets) * interval_s if stagger_enabled else 0.0
            th = threading.Thread(
                target=worker_loop,
                name=f"ping-{st.target_id}",
                args=(
                    st,
                    offset_s,
                    interval_s,
                    timeout_ms,
                    payload_bytes,
                    base_mono,
                    session_id,
                    start_mono,
                    csv_writer,
                    meta_writer,
                    route_ctrl,
                    persisted_state,
                    alerts,
                    alerts_lock,
                    stop_event,
                    alert_detector,
                    wan_tracker,
                    cf_wake_event,
                ),
                daemon=True,
            )
            th.start()
            threads.append(th)

        cf_thread = threading.Thread(
            target=cf_trace_loop,
            name="cf-trace",
            args=(
                cf_interval_s,
                mask_public_ip,
                session_id,
                meta_writer,
                cf_state,
                cf_lock,
                route_ctrl,
                persisted_state,
                alerts,
                alerts_lock,
                stop_event,
                cf_wake_event,
                states,
                route_state,
                route_lock,
            ),
            daemon=True,
        )
        cf_thread.start()

        gap_thread = threading.Thread(
            target=clock_gap_loop,
            name="clock-gap",
            args=(meta_writer, alerts, alerts_lock, stop_event),
            daemon=True,
        )
        gap_thread.start()

        route_thread: Optional[threading.Thread] = None
        if route_ctrl is not None:
            route_thread = threading.Thread(
                target=periodic_route_loop,
                name="route-periodic",
                args=(route_interval_s, route_ctrl, stop_event),
                daemon=True,
            )
            route_thread.start()

        awake_guard = SystemAwakeGuard()
        awake_guard.enable()

        if args.quiet:
            print(f"Monitoring {n_targets} targets (gateway={gateway_auto_ip}) -> {logs_dir}")

        can_poll_keys = (not args.quiet) and (msvcrt is not None) and sys.stdin.isatty()
        prev_wan_state = "OK"
        wan_disp_offset: Dict[str, int] = {"short_cnt": 0, "short_s": 0, "outage_cnt": 0, "outage_s": 0}
        view_reset_mono: Optional[float] = None
        view_reset_hms: Optional[str] = None
        try:
            while not stop_event.is_set():
                if args.duration > 0 and (time.monotonic() - start_mono) >= args.duration:
                    stop_event.set()
                    break
                if alert_detector is not None and _peak_alert_mod is not None:
                    try:
                        in_grace = (time.monotonic() - start_mono) < 62.0
                        ev = alert_detector.evaluate(time.time(), silent_init=in_grace)
                        if alert_enabled and not in_grace and ev == "PEAK_START":
                            _peak_alert_mod.play_bt_chime("peak_start", async_play=True)
                            with alerts_lock:
                                alerts.append(f"[{datetime.now().strftime('%H:%M:%S')}] {tr['alert_start_msg']}")
                        elif alert_enabled and not in_grace and ev == "PEAK_END":
                            _peak_alert_mod.play_bt_chime("peak_end", async_play=True)
                            with alerts_lock:
                                alerts.append(f"[{datetime.now().strftime('%H:%M:%S')}] {tr['alert_end_msg']}")
                    except Exception:
                        pass
                if wan_tracker is not None:
                    try:
                        ws = wan_tracker.status_snapshot()
                        cur_wan_state = str(ws.get("active_state", "OK"))
                        if prev_wan_state in ("WAN_RECONNECT", "WAN_OUTAGE", "INTL_OUTAGE") and cur_wan_state == "OK":
                            # Auto-clear 60s rolling window on WAN recovery so live table shows pure new-IP stats
                            for st_item in states:
                                if st_item.layer != "control":
                                    st_item.clear_window_60()
                        prev_wan_state = cur_wan_state
                    except Exception:
                        pass
                if not args.quiet:
                    render_dashboard(
                        start_mono,
                        participant,
                        awake_guard.active,
                        states,
                        csv_writer,
                        cf_state,
                        cf_lock,
                        route_state,
                        route_lock,
                        alerts,
                        alerts_lock,
                        use_ansi,
                        lang=ui_lang,
                        alert_detector=alert_detector,
                        alert_enabled=alert_enabled,
                        wan_tracker=wan_tracker,
                        corridor_map=corridor_map,
                        wan_disp_offset=wan_disp_offset,
                        view_reset_mono=view_reset_mono,
                        view_reset_hms=view_reset_hms,
                    )
                if can_poll_keys:
                    for _ in range(10):
                        if stop_event.wait(0.1):
                            break
                        try:
                            triggered = False
                            while msvcrt.kbhit():
                                ch = msvcrt.getwch()
                                if ch in ("\x00", "\xe0"):
                                    if msvcrt.kbhit():
                                        msvcrt.getwch()
                                    continue
                                if ch == "\x03":
                                    stop_event.set()
                                    triggered = True
                                    break
                                low_k = ch.lower()
                                if low_k == "a" and alert_detector is not None:
                                    alert_enabled = not alert_enabled
                                    save_peak_alert_pref(root_dir, alert_enabled)
                                    if alert_enabled and _peak_alert_mod is not None:
                                        _peak_alert_mod.prewarm_audio()
                                    with alerts_lock:
                                        alerts.append(
                                            f"[{datetime.now().strftime('%H:%M:%S')}] "
                                            f"{tr['alert_toggled_on'] if alert_enabled else tr['alert_toggled_off']}"
                                        )
                                    triggered = True
                                elif low_k == "t" and _peak_alert_mod is not None:
                                    _peak_alert_mod.play_bt_chime("peak_end", async_play=True)
                                    with alerts_lock:
                                        alerts.append(f"[{datetime.now().strftime('%H:%M:%S')}] {tr['alert_test_msg']}")
                                    triggered = True
                                elif low_k == "r":
                                    now_r = time.time()
                                    view_reset_mono = time.monotonic()
                                    view_reset_hms = datetime.now().strftime("%H:%M:%S")
                                    for st_item in states:
                                        st_item.reset_display_counters(now_r)
                                    if wan_tracker is not None:
                                        ws_r = wan_tracker.status_snapshot()
                                        wan_disp_offset["short_cnt"] = int(ws_r.get("short_blackout_count", 0) or 0)
                                        wan_disp_offset["short_s"] = int(ws_r.get("short_blackout_total_s", 0) or 0)
                                        wan_disp_offset["outage_cnt"] = int(ws_r.get("wan_outage_count", 0) or 0)
                                        wan_disp_offset["outage_s"] = int(ws_r.get("wan_outage_total_s", 0) or 0)
                                    with alerts_lock:
                                        alerts.clear()
                                        alerts.append(f"[{view_reset_hms}] {tr['view_reset_msg']}")
                                    triggered = True
                            if triggered:
                                break
                        except Exception:
                            break
                else:
                    stop_event.wait(1.0)
        except KeyboardInterrupt:
            stop_event.set()
        finally:
            awake_guard.disable()
            stop_event.set()
            for th in threads:
                th.join(timeout=2.5)
            cf_thread.join(timeout=2.0)
            gap_thread.join(timeout=2.0)
            if route_thread is not None:
                route_thread.join(timeout=3.0)

            summary = {
                s.target_id: {
                    "sent": s.sent,
                    "timeouts": s.timeouts,
                    "remote_errors": s.remote_errors,
                    "local_errors": s.local_errors,
                    "loss_pct": round(((s.timeouts + s.remote_errors) / max(1, s.sent - s.local_errors) * 100.0), 3),
                }
                for s in states
            }
            meta_writer.write_event(
                "session_stop",
                {
                    "session_id": session_id,
                    "uptime_seconds": round(time.monotonic() - start_mono, 2),
                    "write_errors": csv_writer.write_errors,
                    "summary": summary,
                },
            )
            csv_writer.close()

        grn = "\x1b[92m" if use_ansi else ""
        rst = "\x1b[0m" if use_ansi else ""
        print(f"{grn}{tr['stopped_ok'].format(name=csv_writer.current_path.name if csv_writer.current_path else '')}{rst}")
        return 0
    finally:
        guard.release()


if __name__ == "__main__":
    raise SystemExit(main())
