"""Lightweight Read-Only Release Version Checker (Zero Auto-Download, Zero Telemetry).

Checks GitHub's public /releases/latest HTTP redirect header (no GitHub API
rate limit, zero code downloaded, zero user data sent), caches the result for
6 hours in app/.update_cache.json, and fails silently when offline.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional, Tuple

REPO_RELEASES_URL = "https://github.com/touhamii/FTTH-DZ-Peak-Monitor/releases/latest"
CACHE_TTL_SECONDS = 6 * 3600  # 6 hours

_APP_DIR = Path(__file__).resolve().parent


def parse_semver(ver: str) -> Optional[Tuple[int, int, int]]:
    """Parse 'v1.2.3' or '1.2' into a comparable (major, minor, patch) tuple."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", (ver or "").strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def is_newer_version(remote_ver: str, local_ver: str) -> bool:
    r = parse_semver(remote_ver)
    l = parse_semver(local_ver)
    if r is None or l is None:
        return False
    return r > l


def extract_version_from_url(location_url: str) -> Optional[str]:
    """Extract '1.1.0' from '.../releases/tag/v1.1.0'."""
    m = re.search(r"/releases/tag/v?(\d+\.\d+(?:\.\d+)?)", location_url or "")
    return m.group(1) if m else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def fetch_latest_version(timeout_s: float = 1.5) -> Optional[str]:
    """Read only the HTTP 302 Location header from /releases/latest (no body download)."""
    opener = urllib.request.build_opener(_NoRedirectHandler)
    req = urllib.request.Request(
        REPO_RELEASES_URL,
        method="HEAD",
        headers={"User-Agent": "FTTH-DZ-PeakMonitor-UpdateCheck/1.0"},
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            loc = resp.headers.get("Location") or resp.geturl()
            return extract_version_from_url(loc)
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            loc = exc.headers.get("Location") or ""
            return extract_version_from_url(loc)
        return None
    except Exception:
        return None


def get_local_version(app_dir: Path) -> str:
    cfg_path = app_dir / "config.json"
    if cfg_path.exists():
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            v = str(data.get("version", "")).strip()
            if v:
                return v
        except (OSError, json.JSONDecodeError):
            pass
    return "1.0.0"


def check_for_update(
    app_dir: Path,
    local_version: Optional[str] = None,
    timeout_s: float = 1.5,
    cache_ttl_s: int = CACHE_TTL_SECONDS,
) -> Optional[str]:
    """Return newer remote version string (e.g. '1.1.0') if available, else None."""
    cur_ver = local_version or get_local_version(app_dir)
    cache_path = app_dir / ".update_cache.json"
    now = time.time()

    latest_ver: Optional[str] = None
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            checked_at = float(cached.get("checked_at", 0.0))
            if (now - checked_at) < cache_ttl_s:
                latest_ver = str(cached.get("latest", "")).strip() or None
                return latest_ver if (latest_ver and is_newer_version(latest_ver, cur_ver)) else None
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass

    latest_ver = fetch_latest_version(timeout_s=timeout_s)
    if latest_ver:
        try:
            cache_path.write_text(
                json.dumps({"checked_at": round(now, 1), "latest": latest_ver}) + "\n",
                encoding="utf-8",
            )
        except OSError:
            pass
        if is_newer_version(latest_ver, cur_ver):
            return latest_ver
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only FTTH-DZ release version check")
    parser.add_argument("--check", action="store_true", help="Print newer version string if available, else empty")
    parser.add_argument("--timeout", type=float, default=1.5, help="Network timeout in seconds")
    args = parser.parse_args()

    if args.check:
        newer = check_for_update(_APP_DIR, timeout_s=args.timeout)
        if newer:
            print(newer)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
