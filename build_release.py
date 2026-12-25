"""Build bit-for-bit reproducible Zero-Install Portable Windows ZIP for FTTH-DZ Peak Monitor.

Clean single-entry portable layout:
  FTTH-DZ-Peak-Monitor-v1.0/
    start_monitor.bat        <-- ONLY file in the root folder!
    app/
      runtime/               <-- Official PSF-signed Python 3.13.12 Embeddable
      ping_monitor.py
      analyze_logs.py
      icmp_win32.py
      config.json
      README.md
      SECURITY.md
      LICENSE
"""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.request
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PYTHON_EMBED_VERSION = "3.13.12"
PYTHON_EMBED_FILENAME = f"python-{PYTHON_EMBED_VERSION}-embed-amd64.zip"
PYTHON_EMBED_URL = f"https://www.python.org/ftp/python/{PYTHON_EMBED_VERSION}/{PYTHON_EMBED_FILENAME}"
# Verified PSF SHA-256 for python-3.13.12-embed-amd64.zip (Authenticode Valid: Python Software Foundation)
EXPECTED_EMBED_SHA256 = "76f238f606250c87c6beac75dccd35ee99070a13490555936abb6cb64ecce3d0"
FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

APP_FILES = [
    ("app/config.json", "app/config.json"),
    ("app/icmp_win32.py", "app/icmp_win32.py"),
    ("app/wan_events.py", "app/wan_events.py"),
    ("app/peak_alert.py", "app/peak_alert.py"),
    ("app/update_check.py", "app/update_check.py"),
    ("app/ping_monitor.py", "app/ping_monitor.py"),
    ("app/analyze_logs.py", "app/analyze_logs.py"),
    ("README.md", "app/README.md"),
    ("SECURITY.md", "app/SECURITY.md"),
    ("LICENSE", "app/LICENSE"),
]

ROOT_FILES = [
    ("start_monitor.bat", "start_monitor.bat"),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_embed_zip(cache_dir: Path) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / PYTHON_EMBED_FILENAME
    if not dest.exists():
        print(f"Downloading official PSF Python Embeddable ({PYTHON_EMBED_VERSION})...")
        req = urllib.request.Request(
            PYTHON_EMBED_URL,
            headers={"User-Agent": "FTTH-DZ-ReleaseBuilder/1.0"},
        )
        with urllib.request.urlopen(req, timeout=60) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
    digest = sha256_file(dest)
    print(f"Python Embeddable SHA-256: {digest}")
    if EXPECTED_EMBED_SHA256 and digest.lower() != EXPECTED_EMBED_SHA256.lower():
        dest.unlink(missing_ok=True)
        raise RuntimeError(
            f"SHA-256 mismatch for {PYTHON_EMBED_FILENAME}! Expected {EXPECTED_EMBED_SHA256}, got {digest}"
        )
    return dest


def patch_pth_file(runtime_dir: Path) -> None:
    """Ensure sibling project scripts in parent app/ directory are importable under embeddable Python."""
    for pth in sorted(runtime_dir.glob("python*._pth")):
        lines = pth.read_text(encoding="utf-8").splitlines()
        if ".." not in [ln.strip() for ln in lines]:
            lines.append("..")
        pth.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def write_deterministic_zip(stage_dir: Path, release_name: str, zip_path: Path) -> None:
    """Package stage_dir with fixed timestamps and sorted entries for deterministic SHA-256."""
    files = sorted(
        (p for p in stage_dir.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(stage_dir).as_posix(),
    )
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            arcname = f"{release_name}/{file_path.relative_to(stage_dir).as_posix()}"
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0  # Windows/DOS normalized
            info.external_attr = 0o644 << 16
            zf.writestr(info, file_path.read_bytes())


def main() -> int:
    cfg = json.loads((BASE_DIR / "app" / "config.json").read_text(encoding="utf-8"))
    version = str(cfg.get("version", "1.0.0"))
    short_ver = ".".join(version.split(".")[:2])
    release_name = f"FTTH-DZ-Peak-Monitor-v{short_ver}"
    zip_name = f"{release_name}-win64-portable.zip"

    cache_dir = BASE_DIR / ".cache"
    dist_dir = BASE_DIR / "dist"
    stage_dir = dist_dir / release_name
    runtime_dir = stage_dir / "app" / "runtime"

    embed_zip = download_embed_zip(cache_dir)

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    runtime_dir.mkdir(parents=True, exist_ok=True)

    print(f"Extracting {embed_zip.name} into app/runtime/...")
    with zipfile.ZipFile(embed_zip, "r") as zf:
        zf.extractall(runtime_dir)
    patch_pth_file(runtime_dir)

    for src_rel, dst_rel in ROOT_FILES + APP_FILES:
        src = BASE_DIR / src_rel
        dst = stage_dir / dst_rel
        if not src.exists():
            raise FileNotFoundError(f"Required release file missing: {src}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.suffix.lower() in (".bat", ".cmd"):
            raw = src.read_bytes()
            if any(byte >= 128 for byte in raw):
                raise RuntimeError(
                    f"Batch file {src_rel} contains non-ASCII bytes; must be pure 7-bit ASCII for cmd.exe safety."
                )
            crlf = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")
            dst.write_bytes(crlf)
        else:
            shutil.copy2(src, dst)

    zip_path = dist_dir / zip_name
    if zip_path.exists():
        zip_path.unlink()

    print(f"Packaging deterministic {zip_name}...")
    write_deterministic_zip(stage_dir, release_name, zip_path)

    zip_sha = sha256_file(zip_path)
    embed_sha = sha256_file(embed_zip)
    sums_path = dist_dir / "SHA256SUMS.txt"
    sums_path.write_text(
        f"{zip_sha}  {zip_name}\n"
        f"# Bundled official PSF runtime ({PYTHON_EMBED_FILENAME}):\n"
        f"# {embed_sha}  {PYTHON_EMBED_FILENAME}\n",
        encoding="utf-8",
    )

    size_mb = zip_path.stat().st_size / (1024 * 1024)
    print("\nRelease built successfully!")
    print(f"  Portable ZIP : {zip_path} ({size_mb:.2f} MB)")
    print(f"  Root Entries : {[p.name for p in sorted(stage_dir.iterdir())]}")
    print(f"  SHA-256      : {zip_sha}")
    print(f"  Checksums    : {sums_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
