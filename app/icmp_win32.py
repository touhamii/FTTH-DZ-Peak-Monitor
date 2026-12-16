"""Native Windows ICMP Echo client using iphlpapi.dll (zero dependencies, no Admin required)."""

from __future__ import annotations

import ctypes
import ipaddress
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

IP_STATUS_MAP = {
    0: "OK",
    11001: "BUF_TOO_SMALL",
    11002: "NET_UNREACH",
    11003: "HOST_UNREACH",
    11004: "PROT_UNREACH",
    11005: "PORT_UNREACH",
    11006: "NO_RESOURCES",
    11007: "BAD_OPTION",
    11008: "HW_ERROR",
    11009: "PACKET_TOO_BIG",
    11010: "TIMEOUT",
    11011: "BAD_REQ",
    11012: "BAD_ROUTE",
    11013: "TTL_EXPIRED",
    11014: "TTL_EXPIRED_REASSEM",
    11015: "PARAM_PROBLEM",
    11016: "SOURCE_QUENCH",
    11018: "BAD_DEST",
    11050: "GENERAL_FAILURE",
}

# Remote router-originated ICMP error statuses (must NOT be treated as local PC/NIC OS errors)
REMOTE_ICMP_STATUSES = frozenset({
    "NET_UNREACH",
    "HOST_UNREACH",
    "PROT_UNREACH",
    "PORT_UNREACH",
    "PACKET_TOO_BIG",
    "TTL_EXPIRED",
    "TTL_EXPIRED_REASSEM",
    "PARAM_PROBLEM",
    "SOURCE_QUENCH",
    "BAD_DEST",
})


class IpOptionInformation(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class IcmpEchoReply(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_uint32),
        ("Status", ctypes.c_uint32),
        ("RoundTripTime", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint16),
        ("Data", ctypes.c_void_p),
        ("Options", IpOptionInformation),
    ]


_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

_iphlpapi.IcmpCreateFile.argtypes = []
_iphlpapi.IcmpCreateFile.restype = ctypes.c_void_p

_iphlpapi.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
_iphlpapi.IcmpCloseHandle.restype = ctypes.c_int

_iphlpapi.IcmpSendEcho.argtypes = [
    ctypes.c_void_p,  # IcmpHandle
    ctypes.c_uint32,  # DestinationAddress
    ctypes.c_void_p,  # RequestData
    ctypes.c_uint16,  # RequestSize
    ctypes.c_void_p,  # RequestOptions
    ctypes.c_void_p,  # ReplyBuffer
    ctypes.c_uint32,  # ReplySize
    ctypes.c_uint32,  # Timeout
]
_iphlpapi.IcmpSendEcho.restype = ctypes.c_uint32

_iphlpapi.GetBestRoute.argtypes = [
    ctypes.c_uint32,  # dwDestAddr
    ctypes.c_uint32,  # dwSourceAddr
    ctypes.c_void_p,  # pBestRoute (MIB_IPFORWARDROW)
]
_iphlpapi.GetBestRoute.restype = ctypes.c_uint32

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
_kernel32.CreateMutexW.restype = ctypes.c_void_p
_kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
_kernel32.CloseHandle.restype = ctypes.c_int
_kernel32.SetThreadExecutionState.argtypes = [ctypes.c_uint32]
_kernel32.SetThreadExecutionState.restype = ctypes.c_uint32

ERROR_ALREADY_EXISTS = 183
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


@dataclass(slots=True)
class PingResult:
    status: str
    rtt_ms: Optional[float]
    ttl: Optional[int]
    reply_ip: str
    error_code: int = 0


def ipv4_to_uint32(ip_str: str) -> int:
    """Convert dotted IPv4 string into native uint32 matching Win32 IPAddr memory layout."""
    packed = socket.inet_aton(ip_str)
    return struct.unpack("=I", packed)[0]


def uint32_to_ipv4(addr: int) -> str:
    """Convert Win32 IPAddr uint32 back to dotted IPv4 string."""
    return socket.inet_ntoa(struct.pack("=I", addr))


def detect_default_gateway(dest_ip: str = "1.1.1.1") -> Optional[str]:
    """Language-independent Win32 IPv4 default gateway detection via iphlpapi.GetBestRoute."""
    try:
        dest_addr = ipv4_to_uint32(dest_ip)
        buf = ctypes.create_string_buffer(64)  # MIB_IPFORWARDROW is 56 bytes (14 DWORDs)
        rc = _iphlpapi.GetBestRoute(dest_addr, 0, buf)
        if rc != 0:
            return None
        next_hop = struct.unpack_from("=I", buf, 12)[0]  # dwForwardNextHop
        if next_hop == 0:
            return None
        gw = uint32_to_ipv4(next_hop)
        if gw in ("0.0.0.0", "127.0.0.1"):
            return None
        return gw
    except OSError:
        return None


def mask_ipv4(ip_str: str, keep_octets: int = 2) -> str:
    """Mask an IPv4 address for public sharing (e.g. 197.114.148.28 -> 197.114.x.x)."""
    s = (ip_str or "").strip()
    if not s or "x" in s.lower():
        return s
    parts = s.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        k = max(1, min(3, int(keep_octets)))
        return ".".join(parts[:k] + ["x"] * (4 - k))
    if ":" in s:
        groups = [g for g in s.split(":") if g]
        return ":".join(groups[:2]) + "::xxxx" if len(groups) >= 2 else "ipv6:masked"
    return s


class SingleInstanceGuard:
    """Win32 named mutex to prevent accidental duplicate monitor launches."""

    def __init__(self, name: str = "FTTH_DZ_Peak_Monitor_SingleInstance") -> None:
        self._name = f"Local\\{name}"
        self._handle: Optional[int] = None
        self.acquired: bool = False

    def acquire(self) -> bool:
        handle = _kernel32.CreateMutexW(None, False, self._name)
        err = ctypes.get_last_error()
        if not handle:
            return True  # Fail-open if OS refuses mutex creation
        if err == ERROR_ALREADY_EXISTS:
            _kernel32.CloseHandle(handle)
            self._handle = None
            self.acquired = False
            return False
        self._handle = handle
        self.acquired = True
        return True

    def release(self) -> None:
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None
            self.acquired = False


class SystemAwakeGuard:
    """Prevent Windows Sleep while monitoring (allows display to turn off; zero Admin required)."""

    def __init__(self) -> None:
        self.active: bool = False

    def enable(self) -> bool:
        try:
            prev = _kernel32.SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
            self.active = bool(prev)
        except OSError:
            self.active = False
        return self.active

    def disable(self) -> None:
        if self.active:
            try:
                _kernel32.SetThreadExecutionState(ES_CONTINUOUS)
            except OSError:
                pass
            self.active = False

    def __enter__(self) -> "SystemAwakeGuard":
        self.enable()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.disable()


class Win32IcmpClient:
    """Thread-dedicated Windows ICMP handle wrapper for low-jitter periodic probing."""

    def __init__(self, payload_bytes: int = 32) -> None:
        self._handle = _iphlpapi.IcmpCreateFile()
        if not self._handle or self._handle == INVALID_HANDLE_VALUE:
            err = ctypes.get_last_error()
            raise OSError(f"IcmpCreateFile failed with Win32 error {err}")
        pattern = b"FTTHDZ_MONITOR_ICMP_PROBE_0123456789"
        self._payload = (pattern * ((payload_bytes // len(pattern)) + 1))[:payload_bytes]
        self._reply_size = ctypes.sizeof(IcmpEchoReply) + len(self._payload) + 64
        self._reply_buf = ctypes.create_string_buffer(self._reply_size)

    def close(self) -> None:
        if getattr(self, "_handle", None):
            _iphlpapi.IcmpCloseHandle(self._handle)
            self._handle = None

    def __enter__(self) -> "Win32IcmpClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def ping(self, ip_str: str, timeout_ms: int = 1000, ttl: Optional[int] = None) -> PingResult:
        """Send one ICMP Echo Request and return precise status, RTT, TTL, and replying IP."""
        dest_addr = ipv4_to_uint32(ip_str)
        ctypes.memset(self._reply_buf, 0, self._reply_size)

        req_opts_ptr = None
        if ttl is not None:
            opts = IpOptionInformation(Ttl=max(1, min(255, int(ttl))), Tos=0, Flags=0, OptionsSize=0, OptionsData=None)
            req_opts_ptr = ctypes.byref(opts)

        t0 = time.perf_counter()
        reply_count = _iphlpapi.IcmpSendEcho(
            self._handle,
            dest_addr,
            self._payload,
            len(self._payload),
            req_opts_ptr,
            self._reply_buf,
            self._reply_size,
            int(timeout_ms),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        if reply_count == 0:
            err = ctypes.get_last_error()
            status = IP_STATUS_MAP.get(err, f"ERR_{err}")
            return PingResult(status=status, rtt_ms=None, ttl=None, reply_ip="", error_code=err)

        reply = IcmpEchoReply.from_buffer_copy(self._reply_buf)
        status = IP_STATUS_MAP.get(reply.Status, f"STATUS_{reply.Status}")
        reply_ip = uint32_to_ipv4(reply.Address) if reply.Address else ""

        if reply.Status == 0:
            rtt_val = float(reply.RoundTripTime)
            if rtt_val == 0.0 and elapsed_ms < 2.0:
                rtt_val = round(elapsed_ms, 2)
            return PingResult(
                status="OK",
                rtt_ms=rtt_val,
                ttl=int(reply.Options.Ttl),
                reply_ip=reply_ip,
                error_code=0,
            )

        # For TTL_EXPIRED (11013), reply_ip is the intermediate router IP and RoundTripTime is valid!
        rtt_err = float(reply.RoundTripTime) if reply.Status == 11013 else None
        return PingResult(
            status=status,
            rtt_ms=rtt_err,
            ttl=int(reply.Options.Ttl) if reply.Options.Ttl else None,
            reply_ip=reply_ip,
            error_code=int(reply.Status),
        )


def is_public_ipv4(ip_str: str) -> bool:
    """Return True only for globally routable public IPv4 addresses (excludes RFC1918/CGNAT/LAN)."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
        return addr.is_global
    except ValueError:
        return False


def resolve_rdns_batch(ips: List[str], timeout_s: float = 2.0) -> Dict[str, str]:
    """Resolve PTR (reverse DNS) hostnames for public IPs with a strict wall-clock cap."""
    public_ips = sorted({ip for ip in ips if is_public_ipv4(ip)})
    if not public_ips:
        return {}

    def _lookup(ip: str) -> Optional[str]:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            return host.rstrip(".") if host else None
        except OSError:
            return None

    results: Dict[str, str] = {}
    pool = ThreadPoolExecutor(max_workers=min(8, len(public_ips)), thread_name_prefix="rdns")
    futures = {pool.submit(_lookup, ip): ip for ip in public_ips}
    deadline = time.monotonic() + timeout_s
    try:
        for fut, ip in futures.items():
            rem = max(0.01, deadline - time.monotonic())
            try:
                host = fut.result(timeout=rem)
                if host:
                    results[ip] = host
            except Exception:
                pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return results


_CIDR_CARRIERS = (
    (ipaddress.IPv4Network("193.251.0.0/16"), "Orange (AS5511)"),
    (ipaddress.IPv4Network("195.22.192.0/19"), "Seabone/Sparkle (AS6762)"),
    (ipaddress.IPv4Network("212.133.0.0/16"), "Colt"),
    (ipaddress.IPv4Network("217.118.0.0/16"), "Colt"),
    (ipaddress.IPv4Network("62.67.0.0/16"), "Lumen/Level3 (AS3356)"),
    (ipaddress.IPv4Network("4.68.0.0/15"), "Lumen/Level3 (AS3356)"),
    (ipaddress.IPv4Network("130.117.0.0/16"), "Cogent (AS174)"),
    (ipaddress.IPv4Network("154.54.0.0/16"), "Cogent (AS174)"),
    (ipaddress.IPv4Network("62.115.0.0/16"), "Arelion/Telia (AS1299)"),
    (ipaddress.IPv4Network("129.250.0.0/16"), "NTT (AS2914)"),
    (ipaddress.IPv4Network("80.81.192.0/21"), "DE-CIX Frankfurt"),
    (ipaddress.IPv4Network("37.49.236.0/22"), "France-IX Paris"),
    (ipaddress.IPv4Network("80.249.208.0/21"), "AMS-IX Amsterdam"),
    (ipaddress.IPv4Network("54.36.0.0/14"), "OVH (AS16276)"),
    (ipaddress.IPv4Network("57.128.0.0/15"), "OVH (AS16276)"),
    (ipaddress.IPv4Network("213.239.192.0/18"), "Hetzner (AS24940)"),
    (ipaddress.IPv4Network("155.133.224.0/19"), "Valve (AS32590)"),
    (ipaddress.IPv4Network("162.254.192.0/21"), "Valve (AS32590)"),
)


def classify_transit_ip(ip_str: str, rdns: Optional[str] = None) -> Optional[str]:
    """Identify known international Tier-1 & IXP carriers via rDNS and exact CIDR blocks."""
    if rdns:
        h = rdns.lower()
        rdns_rules = (
            ("opentransit.net", "Orange (AS5511)"),
            ("seabone.net", "Seabone/Sparkle (AS6762)"),
            ("colt.net", "Colt"),
            ("level3.net", "Lumen/Level3 (AS3356)"),
            ("lumen.com", "Lumen/Level3 (AS3356)"),
            ("cogentco.com", "Cogent (AS174)"),
            ("twelve99.net", "Arelion/Telia (AS1299)"),
            ("gin.ntt.net", "NTT (AS2914)"),
            ("gtt.net", "GTT (AS3257)"),
            ("tatacommunications", "Tata (AS6453)"),
            ("de-cix.net", "DE-CIX Frankfurt"),
            ("franceix.net", "France-IX Paris"),
            ("ams-ix.net", "AMS-IX Amsterdam"),
            ("ovh.net", "OVH (AS16276)"),
            ("hetzner.com", "Hetzner (AS24940)"),
            ("your-server.de", "Hetzner (AS24940)"),
            ("valve.net", "Valve (AS32590)"),
            ("one.one.one.one", "Cloudflare"),
        )
        for token, name in rdns_rules:
            if token in h:
                return name

    if not ip_str:
        return None
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None
    for net, name in _CIDR_CARRIERS:
        if addr in net:
            return name
    return None


def quick_trace(
    ip_str: str,
    max_hops: int = 16,
    timeout_ms: int = 350,
    probes_per_hop: int = 2,
    resolve_rdns: bool = True,
) -> list[dict]:
    """Lightweight multi-probe native Win32 traceroute with bounded public-hop rDNS."""
    hops: list[dict] = []
    probes = max(1, min(3, int(probes_per_hop)))
    with Win32IcmpClient(payload_bytes=32) as client:
        for ttl in range(1, max_hops + 1):
            hop_ip = "*"
            best_rtt: Optional[float] = None
            final_status = "TIMEOUT"
            reached = False
            for _ in range(probes):
                res = client.ping(ip_str, timeout_ms=timeout_ms, ttl=ttl)
                if res.reply_ip:
                    hop_ip = res.reply_ip
                    final_status = res.status
                    if res.rtt_ms is not None:
                        best_rtt = res.rtt_ms if best_rtt is None else min(best_rtt, res.rtt_ms)
                    if res.status == "OK" and res.reply_ip == ip_str:
                        reached = True
                        break
                    # Once we got a clean reply from an intermediate hop, 1 extra reply isn't needed if fast
                    break
            hops.append(
                {
                    "hop": ttl,
                    "ip": hop_ip,
                    "status": final_status,
                    "rtt_ms": best_rtt,
                    "rdns": None,
                    "carrier": None,
                }
            )
            if reached:
                break

    rdns_map: Dict[str, str] = {}
    if resolve_rdns:
        public_ips = [h["ip"] for h in hops if h["hop"] >= 2 and h["ip"] != "*" and is_public_ipv4(h["ip"])]
        rdns_map = resolve_rdns_batch(public_ips, timeout_s=2.0)

    for h in hops:
        ip = h["ip"]
        if ip != "*":
            rdns = rdns_map.get(ip)
            h["rdns"] = rdns
            h["carrier"] = classify_transit_ip(ip, rdns=rdns)

    return hops
