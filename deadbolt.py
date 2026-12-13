#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DEADBOLT SENTINEL
=================
A single-file, zero-dependency, cross-platform host intrusion detection and
containment engine.

Design doctrine
---------------
1. SIGNAL BEFORE VIOLENCE.  The engine first observes. Enforcement is a second,
   explicitly-armed tier. Nothing is filtered until a peer has *proven* hostile
   through behavioural evidence, never through a single stray packet.

2. SUBPOENA, DON'T SNIFF.  We never open a raw socket, never install a packet
   capture driver, never put the NIC in promiscuous mode. We read the kernel's
   own connection ledger (`GetExtendedTcpTable` / `/proc/net/tcp` / `netstat`)
   and we bait attackers with decoy listeners. Passive truth, zero packet loss.

3. BAIT IS BETTER THAN GUESSWORK.  Decoy services on ports nobody legitimate
   should ever touch turn an anonymous scan into an attributable, high-confidence
   event. A hit on a decoy is not a heuristic; it is a confession.

4. FAIL OPEN, NEVER FAIL SILENT.  Every enforced rule carries an owner tag, a
   TTL and a journal entry. Signals, exceptions and resource pressure all roll
   the system back to pure observation. The engine would rather be blind than
   be the reason your network died.

5. TRUST IS STRUCTURAL.  Loopback, our own addresses, the gateway, DNS, private
   RFC1918 peers and anything in the allowlist are *structurally* unactionable.
   The trust matrix is checked before every action, not after.

Zero third-party dependencies: Python 3.6+ standard library only.
Author: doujiaozh
License: MIT
"""

import argparse
import atexit
import hashlib
import json
import math
import os
import platform
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import OrderedDict, deque
from ipaddress import ip_address, ip_network

VERSION = "1.0.0"
CODENAME = "SENTINEL"
WORDMARK = ("DEADBOLT", "SENTINEL")

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
IS_DARWIN = platform.system() == "Darwin"
IS_BSD = platform.system() in ("Darwin", "FreeBSD", "OpenBSD", "NetBSD")

try:
    import ctypes
    from ctypes import wintypes
except Exception:                                            # pragma: no cover
    ctypes = None

# --------------------------------------------------------------------------- #
#  Palette.  Designed to be legible on a 16-colour console and gorgeous on a
#  true-colour one.  Nothing here is decorative: severity owns a hue.
# --------------------------------------------------------------------------- #
PALETTE = {
    "void":    "#05070A",
    "panel":   "#0A0F14",
    "bone":    "#E8F1F5",
    "steel":   "#5A6B75",
    "dim":     "#2E3B44",
    "cyan":    "#00F0FF",
    "alert":   "#FF2D55",
    "amber":   "#FFB300",
    "lime":    "#39FF88",
    "violet":  "#9B7BFF",
}

SEV_COLOR = {
    "info":   "steel",
    "notice": "cyan",
    "warn":   "amber",
    "crit":   "alert",
    "good":   "lime",
}

VERDICTS = ("OBSERVE", "FLAG", "QUARANTINE")
VERDICT_RANK = {v: i for i, v in enumerate(VERDICTS)}

RESERVED_NETS = [
    ip_network("0.0.0.0/8"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("224.0.0.0/4"),      # multicast
    ip_network("240.0.0.0/4"),      # reserved + broadcast
    ip_network("255.255.255.255/32"),
    ip_network("::1/128"),
    ip_network("fe80::/10"),
    ip_network("ff00::/8"),
]

PRIVATE_NETS = [
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("fc00::/7"),
]

# Ports that are, on a normal workstation, almost never a legitimate egress
# destination. Used only as a *weak* signal (+30), never as a verdict.
SUSPECT_EGRESS_PORTS = {
    6667, 6666, 6668, 6669, 6697,      # IRC C2 / botnet rendezvous
    4444, 4445, 31337, 1337, 12345,    # classic reverse-shell handlers
    8333, 18333, 3333, 14444, 45560,   # crypto miners / stratum
    9050, 9001, 9030,                  # Tor
    23, 2323,                          # telnet
    445, 135, 139,                     # SMB / RPC lateral movement
    5900,                              # VNC
}

DEFAULT_DECOY_PORTS = [23, 2323, 3306, 5900, 6379, 9200, 11211, 23231, 31337]

# --------------------------------------------------------------------------- #
#  Small utilities
# --------------------------------------------------------------------------- #


def clamp(value, low, high):
    return low if value < low else (high if value > high else value)


def fmt_duration(seconds):
    seconds = int(max(0, seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return "%d:%02d:%02d" % (h, m, s)
    return "%02d:%02d" % (m, s)


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%.0f%s" % (n, unit)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024.0


def shannon_entropy(counts):
    """Entropy in bits of a discrete distribution given raw counts."""
    total = float(sum(counts))
    if total <= 0:
        return 0.0
    entropy = 0.0
    for c in counts:
        if c <= 0:
            continue
        p = c / total
        entropy -= p * math.log(p, 2)
    return entropy


def coefficient_of_variation(values):
    """|stdev / mean| of a sample.  Machine cadence sits near zero."""
    n = len(values)
    if n < 2:
        return 0.0
    mean = sum(values) / float(n)
    if mean <= 1e-9:
        return 0.0
    var = sum((v - mean) ** 2 for v in values) / float(n - 1)
    return math.sqrt(var) / mean


def human_ip(value):
    """Render an IPv4-mapped IPv6 address as plain IPv4 for display."""
    if isinstance(value, str) and value.startswith("::ffff:") and "." in value:
        return value[7:]
    return value


def ports_signature(ports):
    """Stable short fingerprint of a port list, used in rule tags."""
    joined = ",".join(str(p) for p in sorted(ports))
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()[:8]


def home_dir():
    return os.path.expanduser("~")


_ORIGINAL_CODEPAGE = [None]


def _restore_codepage():
    if _ORIGINAL_CODEPAGE[0] and ctypes is not None:
        try:
            ctypes.windll.kernel32.SetConsoleOutputCP(_ORIGINAL_CODEPAGE[0])
        except Exception:
            pass


def configure_stdio():
    """
    Make the process able to print its own dashboard.

    A Windows console defaults to a legacy code page (GBK on a Chinese install,
    CP1252 elsewhere). The dashboard is built from box-drawing and block glyphs,
    so writing a frame to a GBK stream raises UnicodeEncodeError mid-render and
    takes the whole process with it. Force UTF-8 on the streams, ask the console
    for code page 65001 so the glyphs actually render, and degrade to
    replacement characters rather than crashing if any of that is refused.
    """
    if IS_WINDOWS and ctypes is not None:
        try:
            current = ctypes.windll.kernel32.GetConsoleOutputCP()
            if current and current != 65001:
                if ctypes.windll.kernel32.SetConsoleOutputCP(65001):
                    _ORIGINAL_CODEPAGE[0] = current
                    try:
                        atexit.register(_restore_codepage)
                    except Exception:
                        pass
        except Exception:
            pass
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None:
            continue
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
                continue
            except Exception:
                pass
        try:                                       # Python 3.6 fallback
            import io
            buffer = getattr(stream, "buffer", None)
            if buffer is not None:
                setattr(sys, name, io.TextIOWrapper(
                    buffer, encoding="utf-8", errors="replace", line_buffering=True))
        except Exception:
            pass


def state_dir():
    base = os.environ.get("DEADBOLT_HOME")
    if base:
        path = base
    elif IS_WINDOWS:
        path = os.path.join(os.environ.get("LOCALAPPDATA", home_dir()), "DeadboltSentinel")
    else:
        path = os.path.join(home_dir(), ".deadbolt")
    try:
        if not os.path.isdir(path):
            os.makedirs(path)
    except Exception:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".deadbolt")
        try:
            if not os.path.isdir(path):
                os.makedirs(path)
        except Exception:
            path = os.getcwd()
    return path


# --------------------------------------------------------------------------- #
#  Resource introspection: own CPU time and resident set, no psutil.
# --------------------------------------------------------------------------- #

_PAGE_SIZE = 4096
try:
    if hasattr(os, "sysconf"):
        _PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
except Exception:
    pass


_WIN32_PROTOTYPES = [False]


def win32_kernel32():
    """
    kernel32 with explicit prototypes.

    Without this, ctypes defaults every argument and return value to a 32-bit
    int, which silently truncates HANDLEs on 64-bit Windows and makes perfectly
    valid pseudo-handles fail as ERROR_INVALID_HANDLE.
    """
    if not IS_WINDOWS or ctypes is None:
        return None
    kernel32 = ctypes.windll.kernel32
    if not _WIN32_PROTOTYPES[0]:
        try:
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
            kernel32.QueryFullProcessImageNameW.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                ctypes.POINTER(wintypes.DWORD)]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.GetCurrentProcess.restype = wintypes.HANDLE
            _WIN32_PROTOTYPES[0] = True
        except Exception:
            pass
    return kernel32


def own_rss_bytes():
    try:
        if IS_WINDOWS and ctypes is not None:
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            kernel32 = win32_kernel32()
            psapi = ctypes.windll.psapi
            func = getattr(psapi, "GetProcessMemoryInfo", None) or \
                getattr(kernel32, "K32GetProcessMemoryInfo", None)
            if func is not None:
                func.restype = wintypes.BOOL
                func.argtypes = [wintypes.HANDLE,
                                 ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
                                 wintypes.DWORD]
                if func(kernel32.GetCurrentProcess(), ctypes.byref(counters),
                        counters.cb):
                    return int(counters.WorkingSetSize)
        elif IS_LINUX:
            with open("/proc/self/statm", "r") as handle:
                fields = handle.read().split()
            return int(fields[1]) * _PAGE_SIZE
        else:
            import resource
            usage = resource.getrusage(resource.RUSAGE_SELF)
            rss = getattr(usage, "ru_maxrss", 0)
            return int(rss if IS_DARWIN else rss * 1024)
    except Exception:
        return 0
    return 0


def is_elevated():
    try:
        if IS_WINDOWS and ctypes is not None:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:
        return False


def local_addresses():
    """Best-effort set of addresses owned by this host."""
    found = set()
    for probe in (("8.8.8.8", 53), ("1.1.1.1", 53), ("192.168.1.1", 53)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.2)
            sock.connect(probe)          # UDP connect sends nothing
            found.add(sock.getsockname()[0])
        except Exception:
            pass
        finally:
            sock.close()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except Exception:
        pass
    found.add("127.0.0.1")
    return found


def default_gateway():
    """Parse the platform routing table for the default next hop (best effort)."""
    try:
        if IS_WINDOWS:
            out = _run(["route", "print", "-4"], timeout=6)
            if out:
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                        candidate = parts[2]
                        try:
                            ip_address(candidate)
                            if candidate != "0.0.0.0":
                                return candidate
                        except Exception:
                            pass
        elif IS_LINUX:
            with open("/proc/net/route", "r") as handle:
                for line in handle.readlines()[1:]:
                    fields = line.split()
                    if len(fields) > 2 and fields[1] == "00000000":
                        raw = int(fields[2], 16)
                        return socket.inet_ntoa(struct.pack("<L", raw))
        elif IS_DARWIN:
            out = _run(["route", "-n", "get", "default"], timeout=6)
            if out:
                for line in out.splitlines():
                    if "gateway:" in line:
                        return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None


def dns_servers():
    """Nameservers we must never block, whatever they do."""
    servers = set()
    try:
        if IS_WINDOWS:
            out = _run(["ipconfig", "/all"], timeout=8)
            if out:
                for line in out.splitlines():
                    if "DNS Servers" in line or "DNS 服务器" in line:
                        chunk = line.split(":", 1)[-1].strip()
                        for token in chunk.replace(",", " ").split():
                            try:
                                ip_address(token)
                                servers.add(token)
                            except Exception:
                                pass
        else:
            for path in ("/etc/resolv.conf",):
                if os.path.isfile(path):
                    with open(path, "r") as handle:
                        for line in handle:
                            if line.strip().startswith("nameserver"):
                                token = line.split()[1]
                                try:
                                    ip_address(token)
                                    servers.add(token)
                                except Exception:
                                    pass
    except Exception:
        pass
    return servers


def _run(argv, timeout=6.0):
    """Run a helper binary. Never a shell, never without a timeout, never retried."""
    try:
        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "timeout": timeout,
        }
        if IS_WINDOWS:
            info = subprocess.STARTUPINFO()
            info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            kwargs["startupinfo"] = info
            kwargs["creationflags"] = 0x08000000       # CREATE_NO_WINDOW
        proc = subprocess.run(argv, **kwargs)
        if proc.returncode != 0:
            return ""
        raw = proc.stdout or b""
        for encoding in ("utf-8", "mbcs" if IS_WINDOWS else "latin-1", "latin-1"):
            try:
                return raw.decode(encoding, "replace")
            except Exception:
                continue
        return raw.decode("latin-1", "replace")
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
#  Connection ledger.  One normalized view over three very different kernels.
# --------------------------------------------------------------------------- #

STATE_NAMES = {
    "CLOSED": "CLOSED", "LISTEN": "LISTEN", "SYN_SENT": "SYN_SENT",
    "SYN_RECV": "SYN_RECV", "ESTABLISHED": "ESTAB", "FIN_WAIT1": "FIN_WAIT1",
    "FIN_WAIT2": "FIN_WAIT2", "CLOSE_WAIT": "CLOSE_WAIT", "CLOSING": "CLOSING",
    "LAST_ACK": "LAST_ACK", "TIME_WAIT": "TIME_WAIT", "DELETE": "DELETE",
}

MIB_STATES = {
    1: "CLOSED", 2: "LISTEN", 3: "SYN_SENT", 4: "SYN_RECV", 5: "ESTABLISHED",
    6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING",
    10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE",
}

PROC_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
    "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSED", "08": "CLOSE_WAIT",
    "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


class Conn(object):
    """One row of the kernel's connection ledger."""

    __slots__ = ("local_ip", "local_port", "remote_ip", "remote_port",
                 "state", "pid", "proto")

    def __init__(self, local_ip, local_port, remote_ip, remote_port, state, pid=0, proto="tcp"):
        self.local_ip = local_ip
        self.local_port = int(local_port)
        self.remote_ip = remote_ip
        self.remote_port = int(remote_port)
        self.state = state
        self.pid = int(pid or 0)
        self.proto = proto

    def key(self):
        # State is deliberately excluded: a single connection moves through
        # SYN_SENT -> ESTAB -> CLOSE_WAIT, and treating each transition as a new
        # event would fabricate phantom beats in the cadence series.
        return (self.local_ip, self.local_port, self.remote_ip, self.remote_port, self.proto)

    def __repr__(self):
        return "<Conn %s:%d -> %s:%d %s pid=%d>" % (
            self.local_ip, self.local_port, self.remote_ip, self.remote_port,
            self.state, self.pid)


class NetTableReader(object):
    """Kernel connection-table accessor. Cached for `cache_ttl` seconds."""

    def __init__(self, cache_ttl=0.85):
        self.cache_ttl = cache_ttl
        self._cache = []
        self._cache_at = 0.0
        self.backend = "unknown"
        self.last_error = None
        if IS_WINDOWS:
            self.backend = "iphlpapi"
        elif IS_LINUX:
            self.backend = "procfs"
        elif IS_BSD:
            self.backend = "netstat"

    # -- public ---------------------------------------------------------- #
    def snapshot(self, force=False):
        now = time.monotonic()
        if not force and self._cache and (now - self._cache_at) < self.cache_ttl:
            return self._cache
        try:
            if IS_WINDOWS:
                rows = self._read_windows()
            elif IS_LINUX:
                rows = self._read_procfs()
            elif IS_BSD:
                rows = self._read_netstat()
            else:
                rows = []
        except Exception as exc:                             # never fatal
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            rows = []
        self._cache = rows
        self._cache_at = now
        return rows

    # -- Windows: iphlpapi!GetExtendedTcpTable --------------------------- #
    def _read_windows(self):
        if ctypes is None:
            return []

        class MIB_TCPROW_OWNER_PID(ctypes.Structure):
            _fields_ = [
                ("dwState", wintypes.DWORD),
                ("dwLocalAddr", wintypes.DWORD),
                ("dwLocalPort", wintypes.DWORD),
                ("dwRemoteAddr", wintypes.DWORD),
                ("dwRemotePort", wintypes.DWORD),
                ("dwOwningPid", wintypes.DWORD),
            ]

        af_inet = 2
        table_class = 5          # TCP_TABLE_OWNER_PID_ALL
        iphlpapi = ctypes.windll.iphlpapi
        size = wintypes.DWORD(0)
        result = iphlpapi.GetExtendedTcpTable(
            None, ctypes.byref(size), False, af_inet, table_class, 0)
        if int(size.value) <= 0:
            raise RuntimeError("GetExtendedTcpTable sizing failed (rc=%s)" % result)
        buf = ctypes.create_string_buffer(int(size.value))
        result = iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, af_inet, table_class, 0)
        if result != 0:
            raise RuntimeError("GetExtendedTcpTable rc=%d" % result)
        entry_count = struct.unpack_from("<I", buf.raw, 0)[0]
        stride = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        rows = []
        for index in range(entry_count):
            offset = 4 + index * stride
            if offset + stride > len(buf.raw):
                break
            row = MIB_TCPROW_OWNER_PID.from_buffer_copy(buf.raw[offset:offset + stride])
            rows.append(Conn(
                socket.inet_ntoa(struct.pack("<L", row.dwLocalAddr)),
                socket.ntohs(row.dwLocalPort & 0xFFFF),
                socket.inet_ntoa(struct.pack("<L", row.dwRemoteAddr)),
                socket.ntohs(row.dwRemotePort & 0xFFFF),
                MIB_STATES.get(int(row.dwState), "UNKNOWN"),
                int(row.dwOwningPid),
            ))
        return rows

    # -- Linux: /proc/net/tcp{,6} ---------------------------------------- #
    def _read_procfs(self):
        rows = []
        for path, family in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
            if not os.path.isfile(path):
                continue
            try:
                with open(path, "r") as handle:
                    lines = handle.readlines()
            except Exception:
                continue
            for line in lines[1:]:
                fields = line.split()
                if len(fields) < 10:
                    continue
                try:
                    local_ip, local_port = self._decode_proc_addr(fields[1], family)
                    remote_ip, remote_port = self._decode_proc_addr(fields[2], family)
                    state = PROC_STATES.get(fields[3].upper(), "UNKNOWN")
                    inode = fields[9]
                    pid = 0
                    if inode not in ("0", "-"):
                        pid = self._pid_for_inode(inode)
                    rows.append(Conn(local_ip, local_port, remote_ip, remote_port, state, pid))
                except Exception:
                    continue
        return rows

    @staticmethod
    def _decode_proc_addr(token, family=4):
        addr_hex, port_hex = token.split(":")
        port = int(port_hex, 16)
        if family == 4:
            raw = struct.pack("<L", int(addr_hex, 16))
            return socket.inet_ntoa(raw), port
        # IPv6 in procfs is 4 little-endian 32-bit words.
        chunks = [int(addr_hex[i:i + 8], 16) for i in range(0, 32, 8)]
        raw = b"".join(struct.pack("<L", c) for c in chunks)
        return socket.inet_ntop(socket.AF_INET6, raw), port

    def _pid_for_inode(self, inode):
        cache = getattr(self, "_inode_cache", None)
        if cache is None:
            cache = self._inode_cache = {}
        if inode in cache:
            return cache[inode]
        pid = 0
        target = "socket:[%s]" % inode
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                fd_dir = "/proc/%s/fd" % entry
                try:
                    for fd in os.listdir(fd_dir):
                        try:
                            if os.readlink(os.path.join(fd_dir, fd)) == target:
                                pid = int(entry)
                                raise StopIteration
                        except OSError:
                            continue
                except (OSError, StopIteration):
                    if pid:
                        break
        except Exception:
            pid = 0
        if len(cache) > 4096:
            cache.clear()
        cache[inode] = pid
        return pid

    # -- BSD/macOS: netstat ---------------------------------------------- #
    def _read_netstat(self):
        rows = []
        text = _run(["netstat", "-an", "-p", "tcp"], timeout=6)
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 5 or not parts[0].startswith("tcp"):
                continue
            local, remote = parts[3], parts[4]
            state = parts[5] if len(parts) > 5 else "UNKNOWN"
            if state in ("(state)", "Local"):
                continue
            try:
                local_ip, local_port = self._split_bsd(local)
                remote_ip, remote_port = self._split_bsd(remote)
            except Exception:
                continue
            rows.append(Conn(local_ip, local_port, remote_ip, remote_port,
                             state.replace("CLOSED", "CLOSED")))
        return rows

    @staticmethod
    def _split_bsd(token):
        if "." not in token:
            raise ValueError("no port")
        addr, port = token.rsplit(".", 1)
        if not port.isdigit():
            raise ValueError("bad port")
        if not addr:
            addr = "0.0.0.0"
        return addr, int(port)


class ProcessNamer(object):
    """PID -> executable name, cached and bounded."""

    def __init__(self, cache_ttl=30.0, cap=2048):
        self.cache_ttl = cache_ttl
        self.cap = cap
        self._cache = OrderedDict()

    def name(self, pid):
        if not pid:
            return ""
        now = time.monotonic()
        hit = self._cache.get(pid)
        if hit and (now - hit[1]) < self.cache_ttl:
            return hit[0]
        name = self._lookup(pid)
        self._cache[pid] = (name, now)
        self._cache.move_to_end(pid)
        while len(self._cache) > self.cap:
            self._cache.popitem(last=False)
        return name

    def known(self, pid):
        """True when the answer is already cached -- costs nothing to ask."""
        if not pid:
            return True
        hit = self._cache.get(pid)
        return bool(hit and (time.monotonic() - hit[1]) < self.cache_ttl)

    def _lookup(self, pid):
        try:
            if IS_WINDOWS and ctypes is not None:
                kernel32 = win32_kernel32()
                process_query_limited = 0x1000
                process_query_information = 0x0400
                handle = kernel32.OpenProcess(process_query_limited, False, pid)
                if not handle:
                    handle = kernel32.OpenProcess(process_query_information, False, pid)
                if not handle:
                    return ""
                try:
                    size = wintypes.DWORD(1024)
                    buf = ctypes.create_unicode_buffer(1024)
                    if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                        return os.path.basename(buf.value)
                finally:
                    kernel32.CloseHandle(handle)
            elif IS_LINUX:
                try:
                    with open("/proc/%d/comm" % pid, "r") as handle:
                        return handle.read().strip()[:48]
                except Exception:
                    return ""
            elif IS_BSD:
                out = _run(["ps", "-o", "comm=", "-p", str(pid)], timeout=4)
                return os.path.basename(out.strip())[:48]
        except Exception:
            return ""
        return ""


# --------------------------------------------------------------------------- #
#  Events & feed
# --------------------------------------------------------------------------- #


class Event(object):
    """A single thing that happened, as seen by the sensor layer."""

    __slots__ = ("ts", "kind", "severity", "peer", "detail", "source", "port", "payload")

    def __init__(self, kind, severity, peer="", detail="", source="ledger", port=0, payload=""):
        self.ts = time.time()
        self.kind = kind
        self.severity = severity
        self.peer = peer
        self.detail = detail
        self.source = source
        self.port = port
        self.payload = payload

    def as_dict(self):
        return {
            "t": round(self.ts, 3),
            "kind": self.kind,
            "sev": self.severity,
            "peer": self.peer,
            "port": self.port,
            "source": self.source,
            "detail": self.detail,
            "payload": self.payload,
        }

    def stamp(self):
        return time.strftime("%H:%M:%S", time.localtime(self.ts))


class Feed(object):
    """Bounded, thread-safe ring of recent events."""

    def __init__(self, capacity=400):
        self.capacity = capacity
        self._items = deque(maxlen=capacity)
        self._lock = threading.Lock()
        self.counters = {"total": 0, "info": 0, "notice": 0, "warn": 0, "crit": 0, "good": 0}
        # Monotonic per-kind tally. The ring above is bounded and therefore
        # *lossy*: under load, early events are evicted before anyone can read
        # them. Anything that needs to survive a storm is counted here instead.
        self.kinds = {}
        self.on_event = None

    def push(self, event):
        with self._lock:
            self._items.append(event)
            self.counters["total"] += 1
            key = event.severity if event.severity in self.counters else "info"
            self.counters[key] += 1
            self.kinds[event.kind] = self.kinds.get(event.kind, 0) + 1
        observer = self.on_event
        if observer is not None:
            try:
                observer(event)
            except Exception:
                self.on_event = None

    def recent(self, n=12):
        with self._lock:
            items = list(self._items)
        return items[-n:][::-1]

    def all(self):
        with self._lock:
            return list(self._items)


# --------------------------------------------------------------------------- #
#  Decoy mesh.  A honeypot built from plain sockets and select(), which means
#  it costs one file descriptor and zero CPU when idle, cannot be tricked into
#  consuming memory, and can never interfere with a real service: if the port is
#  taken we simply do not open it.
# --------------------------------------------------------------------------- #

DECOY_BANNERS = {
    23: b"\r\nlogin: ",
    2323: b"\r\nlogin: ",
    3306: (b"J\x00\x00\x00\x0a5.7.33-log\x00\x08\x00\x00\x00\x00\x00\x00\x00"
           b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x7f\x21"
           b"\x00\x0c\x02\x00\x7f\x80\x15\x00\x00\x00\x00\x00\x00\x00\x00\x00"
           b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    6379: b"",
    9200: (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
           b"Content-Length: 63\r\n\r\n"
           b'{"cluster_name":"prod","version":{"number":"7.10.2","lucene":"8.7.0"}}'),
    11211: b"",
    5900: b"RFB 003.008\n",
    23231: b"",
    31337: b"",
    4444: b"",
    8081: b"HTTP/1.1 400 Bad Request\r\nServer: nginx/1.18.0\r\n\r\n",
}

PAYLOAD_LABELS = {
    "redis_pwn":      ("EXPLOIT_REFLEX", "crit", "Redis CONFIG/SLAVEOF write primitive"),
    "traversal":      ("EXPLOIT_REFLEX", "crit", "path traversal payload"),
    "miner":          ("EXPLOIT_REFLEX", "crit", "stratum mining handshake"),
    "mysql_auth":     ("EXPLOIT_REFLEX", "crit", "MySQL authentication probe"),
    "ssh_probe":      ("EXPLOIT_REFLEX", "warn", "SSH banner probe"),
    "http_probe":     ("EXPLOIT_REFLEX", "warn", "HTTP request on non-HTTP decoy"),
    "binary_blob":    ("EXPLOIT_REFLEX", "warn", "high-entropy binary payload"),
    "stray_bytes":    ("EXPLOIT_REFLEX", "notice", "unclassified bytes on a decoy port"),
    "empty":          ("SILENT_PROBE", "notice", "connected, sent nothing"),
}

PAYLOAD_WEIGHT = {
    "redis_pwn": 62, "traversal": 58, "miner": 60, "mysql_auth": 52,
    "ssh_probe": 34, "http_probe": 30, "binary_blob": 30, "stray_bytes": 24,
    "empty": 18,
}


def classify_payload(data):
    """Return a list of payload labels for bytes observed on a decoy port."""
    labels = []
    if not data:
        return ["empty"]
    low = data.lower()
    if b"ssh-" in low[:32]:
        labels.append("ssh_probe")
    if low[:8].startswith((b"get ", b"post ", b"head ", b"option", b"put ")) or b" http/1." in low:
        labels.append("http_probe")
    if b"../" in low or b"..\\" in low or b"etc/passwd" in low or b"%2e%2e" in low:
        labels.append("traversal")
    if (b"config " in low or b"slaveof" in low or b"replconf" in low
            or b"module load" in low or b"save " in low and b"\r\n" in low):
        labels.append("redis_pwn")
    if b"mining.subscribe" in low or b"stratum" in low or b"login" in low and b"wallet" in low:
        labels.append("miner")
    if b"mysql_native_password" in low or b"root" in low and b"\x00mysql" in low:
        labels.append("mysql_auth")
    if len(data) >= 24:
        counts = {}
        for byte in data[:512]:
            counts[byte] = counts.get(byte, 0) + 1
        if shannon_entropy(list(counts.values())) > 6.6:
            labels.append("binary_blob")
    if not labels:
        labels.append("stray_bytes")
    return labels


class EventLog(object):
    """
    Append-only JSONL record of everything the engine decided and why.

    A security tool whose findings evaporate when the window scrolls is a toy.
    This is the durable memory: one JSON object per line, greppable, tail-able,
    and readable by anything that can read text.

    Resource contract, because a logger that costs CPU is a logger that gets
    switched off:

      * `submit()` only appends to a bounded deque under a short lock. It never
        touches the disk, so the decoy thread and the sensor thread never block
        on I/O.
      * `flush()` runs once per tick from the main loop and writes the batch in
        a single buffered pass.
      * the queue is bounded, so a flood cannot grow memory without limit. What
        it *can* do is outrun the flusher; when that happens records are dropped
        and counted, and the count itself is written out.
      * the file rotates by size with a fixed number of generations, so disk
        usage is capped by construction rather than by hope.
      * every failure path disables the logger and leaves the sensor running.
        Losing the log must never cost you the detector.
    """

    SCHEMA = 1

    def __init__(self, path, max_bytes=8 * 1024 * 1024, max_files=3,
                 capacity=4096, log=None):
        self.path = path
        self.max_bytes = max(64 * 1024, int(max_bytes))
        self.max_files = max(1, int(max_files))
        self.log = log or (lambda message, level="info": None)
        self._queue = deque(maxlen=int(capacity))
        self._lock = threading.Lock()
        self._handle = None
        self._size = 0
        self.records = 0
        self.suppressed = 0
        self.rotations = 0
        self.failed = False
        self._known_size()

    def _known_size(self):
        try:
            self._size = os.path.getsize(self.path) if os.path.isfile(self.path) else 0
        except Exception:
            self._size = 0

    def _open(self):
        if self._handle is not None:
            return self._handle
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory)
        self._handle = open(self.path, "a", encoding="utf-8", errors="replace")
        return self._handle

    # -- producers (never block, never raise) ------------------------------ #
    def submit(self, event):
        return self.record(event.as_dict())

    def record(self, payload):
        try:
            # Canonicalise the address field. Feed events carry it as "peer"
            # while engine records use "ip"; a log where half the lines cannot
            # be found by address is a log that cannot be investigated.
            if "ip" not in payload:
                address = payload.get("peer")
                if address:
                    payload["ip"] = address
            payload.setdefault("schema", self.SCHEMA)
            line = json.dumps(payload, separators=(",", ":"), default=str)
        except Exception:
            return False
        with self._lock:
            if len(self._queue) >= self._queue.maxlen:
                self.suppressed += 1
                return False
            self._queue.append(line)
            return True

    # -- consumer (called once per tick) ---------------------------------- #
    def flush(self):
        if self.failed:
            return 0
        with self._lock:
            batch = list(self._queue)
            self._queue.clear()
            suppressed = self.suppressed
            self.suppressed = 0
        if suppressed:
            batch.append(json.dumps({"schema": self.SCHEMA, "t": round(time.time(), 3),
                                     "kind": "log_suppressed", "dropped": suppressed,
                                     "reason": "queue ceiling"}, separators=(",", ":")))
        if not batch:
            return 0
        try:
            blob = "\n".join(batch) + "\n"
            size = len(blob.encode("utf-8", "replace"))
            if self._size > 0 and self._size + size > self.max_bytes:
                self._rotate()
            handle = self._open()
            handle.write(blob)
            handle.flush()
            self._size += size
            self.records += len(batch)
            if self._size > self.max_bytes:
                # A single batch larger than the budget (a long pause, or a
                # storm drained all at once). Rotate it out now so the next
                # batch starts clean instead of piling onto an oversized file.
                self._rotate()
            return len(batch)
        except Exception as exc:
            self.failed = True
            self.log("event log disabled after write failure: %s" % exc, "crit")
            try:
                if self._handle is not None:
                    self._handle.close()
            except Exception:
                pass
            self._handle = None
            return 0

    def _rotate(self):
        try:
            if self._handle is not None:
                self._handle.close()
                self._handle = None
            oldest = "%s.%d" % (self.path, self.max_files)
            if os.path.exists(oldest):
                os.remove(oldest)
            for index in range(self.max_files - 1, 0, -1):
                source = "%s.%d" % (self.path, index)
                target = "%s.%d" % (self.path, index + 1)
                if os.path.exists(source):
                    os.replace(source, target)
            if os.path.exists(self.path):
                os.replace(self.path, self.path + ".1")
            self._size = 0
            self.rotations += 1
        except Exception as exc:
            self.failed = True
            self.log("event log rotation failed: %s" % exc, "crit")

    def close(self):
        self.flush()
        try:
            if self._handle is not None:
                self._handle.close()
        except Exception:
            pass
        self._handle = None

    # -- reader ------------------------------------------------------------ #
    def _paths(self):
        generations = [self.path]
        for index in range(1, self.max_files + 1):
            generations.append("%s.%d" % (self.path, index))
        return [path for path in generations if os.path.isfile(path)]

    def read(self, limit=200, ip=None, kinds=None, since=None):
        """
        Newest-first records, optionally filtered.

        Reads the current generation first and only widens to rotated files if
        the caller still needs more, so a routine tail stays cheap.
        """
        found = []
        budget = max(1, int(limit))
        for path in self._paths():
            scanned = self._scan_lines(path, budget * 4 + 64)
            for line in reversed(scanned):
                try:
                    item = json.loads(line)
                except Exception:
                    continue
                if ip and item.get("ip") != ip:
                    continue
                if kinds and item.get("kind") not in kinds:
                    continue
                if since is not None and float(item.get("t", 0)) < since:
                    continue
                found.append(item)
                if len(found) >= budget:
                    return found
            if found:
                break
        return found

    @staticmethod
    def _scan_lines(path, cap):
        """
        Return up to `cap` trailing lines of `path`, in file (oldest-first) order.

        Walks the file backwards a block at a time so tailing a multi-megabyte
        log costs a few reads instead of the whole file.
        """
        try:
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                position = handle.tell()
                block = 8192
                buffer = b""
                lines = []
                while position > 0 and len(lines) < cap:
                    step = min(block, position)
                    position -= step
                    handle.seek(position)
                    buffer = handle.read(step) + buffer
                    parts = buffer.split(b"\n")
                    buffer = parts[0]
                    lines = [part for part in parts[1:] if part.strip()] + lines
                if buffer.strip():
                    lines.insert(0, buffer)
                return [line.decode("utf-8", "replace") for line in lines[-cap:]]
        except Exception:
            return []

    def stats(self):
        with self._lock:
            pending = len(self._queue)
        return {"path": self.path, "enabled": not self.failed,
                "records": self.records, "pending": pending,
                "suppressed": self.suppressed, "rotations": self.rotations,
                "bytes": self._size, "max_bytes": self.max_bytes,
                "max_files": self.max_files}


class Honeypot(object):
    """
    Decoy listener mesh.

    Resource contract:
      * one daemon thread, one select() call, 0.5 s tick -> effectively 0 % CPU idle
      * at most `max_conns` simultaneous client sockets; excess is refused
      * accept rate is capped per second; a flood is *detected*, not served
      * every client socket carries a hard deadline and is closed unconditionally
      * binding never steals a port: on Windows SO_REUSEADDR is never used, so a
        port already owned by a real service simply fails to bind and is skipped.
    """

    def __init__(self, ports, feed, bind_ip="0.0.0.0", max_conns=64,
                 max_accept_per_sec=128, read_deadline=1.6, max_read=768):
        self.requested = list(ports)
        self.feed = feed
        self.bind_ip = bind_ip
        self.max_conns = max_conns
        self.max_accept_per_sec = max_accept_per_sec
        self.read_deadline = read_deadline
        self.max_read = max_read
        self.active_ports = []
        self.skipped = []
        self._listeners = {}
        self._clients = {}
        self._thread = None
        self._stop = threading.Event()
        self._selector = None
        self._accept_window = deque(maxlen=256)
        self.hits = 0
        self.flood_events = 0
        # Decoy telemetry is aggregated here and drained by the sensor thread.
        # It must NOT be read back out of the display feed: that is a ring
        # buffer, so a cursor over it silently loses events exactly when events
        # matter most -- during a flood.
        self._pending = OrderedDict()
        self._pending_lock = threading.Lock()
        self.dropped = 0

    # -- telemetry hand-off ------------------------------------------------ #
    def _record(self, ip, port=None, payload=None, flood=False):
        with self._pending_lock:
            entry = self._pending.get(ip)
            if entry is None:
                if len(self._pending) >= 512:
                    self.dropped += 1
                    return
                entry = {"hits": 0, "ports": [], "payloads": [], "floods": 0}
                self._pending[ip] = entry
            else:
                self._pending.move_to_end(ip)
            if flood:
                entry["floods"] += 1
                return
            if port is not None:
                entry["hits"] += 1
                if len(entry["ports"]) < 192:
                    entry["ports"].append((port, time.time()))
            if payload:
                entry["payloads"].append(payload)

    def drain(self):
        with self._pending_lock:
            batch = list(self._pending.items())
            self._pending.clear()
        return batch

    # -- lifecycle -------------------------------------------------------- #
    def start(self):
        if self._thread is not None:
            return self.active_ports
        try:
            import selectors
            self._selector = selectors.DefaultSelector()
        except Exception:
            self._selector = None
        for port in self.requested:
            sock = self._bind(port)
            if sock is None:
                continue
            self._listeners[port] = sock
            self.active_ports.append(port)
            if self._selector is not None:
                try:
                    self._selector.register(sock, selectors.EVENT_READ, ("listen", port))
                except Exception:
                    pass
        if not self._listeners:
            return []
        self._thread = threading.Thread(target=self._loop, name="deadbolt-decoy")
        self._thread.daemon = True
        self._thread.start()
        return self.active_ports

    def _bind(self, port):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if IS_WINDOWS:
                # NEVER SO_REUSEADDR here: on Windows it permits hijacking a
                # port that a legitimate service already owns.
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except Exception:
                    pass
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setblocking(False)
            sock.bind((self.bind_ip, port))
            # A deep backlog matters: with listen(8) the kernel itself refuses
            # most of a flood before this process ever sees it, which blinds
            # the very detector that should be reporting the flood.
            sock.listen(128)
            return sock
        except Exception:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            self.skipped.append(port)
            return None

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        for sock in list(self._listeners.values()) + [c[0] for c in self._clients.values()]:
            try:
                sock.close()
            except Exception:
                pass
        self._listeners.clear()
        self._clients.clear()
        if self._selector is not None:
            try:
                self._selector.close()
            except Exception:
                pass
            self._selector = None
        self._thread = None

    # -- internals -------------------------------------------------------- #
    def _too_fast(self):
        now = time.monotonic()
        self._accept_window.append(now)
        return len([t for t in self._accept_window if now - t <= 1.0]) > self.max_accept_per_sec

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._pump()
            except Exception as exc:                          # never fatal
                self.feed.push(Event("SENSOR_ERROR", "warn", detail="decoy: %s" % exc,
                                     source="honeypot"))
                self._stop.wait(1.0)

    def _pump(self):
        """
        One scheduling turn. The blocking select() *is* the pacing mechanism:
        adding a sleep after it would turn this thread into a busy loop and
        burn CPU for no benefit, which is exactly the kind of thing this tool
        is supposed to be too well-behaved to do.
        """
        now = time.monotonic()
        for fileno, entry in list(self._clients.items()):
            if now > entry[4]:
                self._close_client(fileno)

        if self._selector is not None:
            for key, _mask in self._selector.select(timeout=0.5):
                if key.data[0] == "listen":
                    self._accept(key.data[1])
                else:
                    self._read_client(key.fileobj.fileno())
        else:                                                 # pragma: no cover
            self._stop.wait(0.5)

    def _accept(self, port):
        listener = self._listeners.get(port)
        if listener is None:
            return
        try:
            client, addr = listener.accept()
        except Exception:
            time.sleep(0.002)
            return
        import selectors
        peer = human_ip(addr[0])
        if self._too_fast() or len(self._clients) >= self.max_conns:
            try:
                client.close()
            except Exception:
                pass
            self.flood_events += 1
            self._record(peer, flood=True)
            if self.flood_events % 25 == 1:
                self.feed.push(Event("DECOY_FLOOD", "crit", peer=peer, port=port,
                                     detail="decoy accept ceiling hit, refusing",
                                     source="honeypot"))
            return
        try:
            client.setblocking(False)
            client.settimeout(self.read_deadline)
        except Exception:
            pass
        fileno = client.fileno()
        self.hits += 1
        self._record(peer, port=port)
        self._clients[fileno] = [client, peer, port, bytearray(),
                                 time.monotonic() + self.read_deadline]
        self.feed.push(Event("DECOY_TOUCH", "crit", peer=peer, port=port,
                             detail="connection to decoy service %d" % port,
                             source="honeypot"))
        banner = DECOY_BANNERS.get(port, b"")
        if banner:
            try:
                client.send(banner)
            except Exception:
                pass
        if self._selector is not None:
            try:
                self._selector.register(client, selectors.EVENT_READ, ("client", port))
            except Exception:
                self._close_client(fileno)

    def _read_client(self, fileno):
        entry = self._clients.get(fileno)
        if entry is None:
            return
        sock = entry[0]
        try:
            chunk = sock.recv(min(self.max_read, 4096))
        except Exception:
            chunk = b""
        if chunk:
            budget = self.max_read - len(entry[3])
            if budget > 0:
                entry[3].extend(chunk[:budget])
            if len(entry[3]) >= self.max_read:
                self._close_client(fileno)
            return
        self._close_client(fileno)

    def _close_client(self, fileno):
        entry = self._clients.pop(fileno, None)
        if entry is None:
            return
        sock, peer, port, data = entry[0], entry[1], entry[2], bytes(entry[3])
        if self._selector is not None:
            try:
                self._selector.unregister(sock)
            except Exception:
                pass
        try:
            sock.close()
        except Exception:
            pass
        labels = classify_payload(data)
        for label in labels:
            kind, severity, detail = PAYLOAD_LABELS.get(
                label, ("EXPLOIT_REFLEX", "warn", label))
            self._record(peer, payload=label)
            self.feed.push(Event(kind, severity, peer=peer, port=port,
                                 detail=detail, payload=label, source="honeypot"))


# --------------------------------------------------------------------------- #
#  Configuration
# --------------------------------------------------------------------------- #

DEFAULT_CONFIG = {
    "tick_seconds": 1.0,
    "window_seconds": 60,
    "max_peers": 4096,
    "decoy_ports": list(DEFAULT_DECOY_PORTS),
    "decoy_bind": "0.0.0.0",
    "decoy_max_conns": 64,
    "flag_threshold": 35,
    "quarantine_threshold": 70,
    "allow_private_peers": False,
    "allowlist": [],
    "remember_peers": True,
    "event_log": None,
    "event_log_max_mb": 8,
    "enforcement": {
        "mode": "observe",          # observe | simulate | stub | netsh | iptables | pfctl
        "ttl_seconds": 600,
        "max_rules": 64,
        "max_actions_per_min": 12,
        "require_elevation": True,
    },
    "guardian": {
        "cpu_budget_pct": 25.0,
        "rss_budget_mb": 192,
        "max_tick_seconds": 5.0,
        "strikes": 5,
    },
}


def merge_config(base, override):
    """Shallow-merge nested dict config, ignoring unknown keys."""
    result = {}
    for key, value in base.items():
        if isinstance(value, dict):
            result[key] = merge_config(value, override.get(key, {}) if isinstance(override, dict) else {})
        else:
            result[key] = list(value) if isinstance(value, list) else value
    if isinstance(override, dict):
        for key, value in override.items():
            if key in result and not isinstance(result[key], dict):
                result[key] = value
    return result


# --------------------------------------------------------------------------- #
#  Peer state & behavioural scoring
# --------------------------------------------------------------------------- #

RECENT_EVENT_CAP = 192
CADENCE_CAP = 32
CADENCE_KEYS_CAP = 64


LIFECYCLE_STATES = ("NEW", "WATCH", "FLAG", "HOSTILE", "CONTAINED",
                    "COOLING", "ARCHIVED")

LIFECYCLE_RANK = {state: index for index, state in enumerate(LIFECYCLE_STATES)}

HOT_STATES = ("FLAG", "HOSTILE", "CONTAINED")


class Lifecycle(object):
    """
    Auditable peer lifecycle, layered above the raw severity label.

    `verdict` answers "how bad does this look right now", which flaps every time
    a score wobbles across a threshold. That is fine for a gauge and useless for
    an operator: a peer oscillating between 34 and 36 would emit a fresh
    "THREAT_FLAGGED" event on every upswing, and a peer that stopped attacking
    would stay hot forever because nothing ever lowered it.

    The lifecycle adds the two things a threshold cannot express -- hysteresis
    and a cooldown -- plus a bounded transition trail that says how a peer got
    where it is. Alerting is driven by transitions, not by level.
    """

    __slots__ = ("state", "since", "trail", "peak", "cooling_for")

    def __init__(self, now):
        self.state = "NEW"
        self.since = now
        self.peak = "NEW"
        self.cooling_for = 0.0
        self.trail = deque(maxlen=16)

    def _move(self, state, now, reason):
        previous = self.state
        self.state = state
        self.since = now
        if LIFECYCLE_RANK[state] > LIFECYCLE_RANK[self.peak]:
            self.peak = state
        self.trail.append((round(now, 3), previous, state, reason))
        return (previous, state, reason)

    def advance(self, now, score, flag_at, hostile_at, contained,
                cooling_seconds=45.0, archive_seconds=300.0, idle=0.0,
                hysteresis=10.0):
        """
        Returns a transition tuple when the state changed, otherwise None.

        Escalation may skip levels (a decoy hit goes straight to hostile), but
        de-escalation must cross a *lower* exit threshold than the entry
        threshold, and then survive a cooldown. A single threshold would flap:
        a peer alternating between 30 and 36 would emit a transition on every
        sample, which is precisely the noise this machine exists to remove.
        """
        exit_at = max(0.0, flag_at - hysteresis)
        state = self.state

        if state == "ARCHIVED":
            if idle < archive_seconds:
                return self._move("WATCH", now, "evidence-resumed")
            return None

        if contained:
            if state != "CONTAINED":
                return self._move("CONTAINED", now, "rule-applied")
            return None

        if score >= hostile_at:
            if state != "HOSTILE":
                return self._move("HOSTILE", now, "score>=%.0f" % hostile_at)
            return None

        if score >= flag_at:
            if state == "HOSTILE":
                return self._move("FLAG", now, "score-decayed")
            if state != "FLAG":
                return self._move("FLAG", now, "score>=%.0f" % flag_at)
            return None

        if state in HOT_STATES:
            if score < exit_at:
                self.cooling_for = cooling_seconds
                return self._move("COOLING", now, "score<%.0f" % exit_at)
            return None

        if state == "COOLING":
            if (now - self.since) >= cooling_seconds:
                return self._move("WATCH", now, "cooldown-elapsed")
            return None

        if state == "NEW":
            return self._move("WATCH", now, "first-contact")

        if state == "WATCH" and idle > archive_seconds:
            return self._move("ARCHIVED", now, "idle")

        return None

    def hot(self):
        return self.state in HOT_STATES

    def as_dict(self):
        return {"state": self.state, "peak": self.peak,
                "since": round(self.since, 3),
                "trail": [{"t": t, "from": a, "to": b, "why": c}
                          for t, a, b, c in self.trail]}


class ReputationStore(object):
    """
    Cross-run reputation, deliberately capped below the conviction threshold.

    The engine forgets everything on restart, which means a scanner that hammers
    this host every night is treated as a stranger every night. This store keeps
    a decaying memory of who has misbehaved.

    Two constraints keep it honest and keep it from becoming a blacklist:

      * the contribution is capped at REPUTATION_CAP (30), which is below the
        default flag threshold of 35 -- reputation alone can never convict, it
        can only push a borderline peer over when fresh evidence agrees;
      * every entry decays on a half-life, so a host that reforms is forgotten
        rather than punished forever.

    Persistence is atomic (write, then replace) and bounded, so an interrupted
    write cannot corrupt the file and a hostile network cannot grow it without
    limit.
    """

    VERSION = 1
    CAP = 2048
    HALF_LIFE = 86400.0

    def __init__(self, path, capacity=None, half_life=None, log=None):
        self.path = path
        self.capacity = capacity or self.CAP
        self.half_life = half_life or self.HALF_LIFE
        self.log = log or (lambda message, level="info": None)
        self.entries = {}
        self.writes = 0
        self.hits = 0
        self.dirty = False

    def load(self):
        try:
            if not os.path.isfile(self.path):
                return 0
            with open(self.path, "r") as handle:
                payload = json.load(handle)
            if payload.get("version") != self.VERSION:
                return 0
            for entry in payload.get("entries", []):
                ip = entry.get("ip")
                if not ip:
                    continue
                self.entries[ip] = {
                    "worst": float(entry.get("worst", 0.0)),
                    "hits": int(entry.get("hits", 0)),
                    "seen": float(entry.get("seen", 0.0)),
                }
            return len(self.entries)
        except Exception as exc:
            self.log("reputation load failed: %s" % exc, "warn")
            self.entries = {}
            return 0

    def save(self):
        if not self.dirty:
            return False
        try:
            ranked = sorted(self.entries.items(),
                            key=lambda item: (item[1]["worst"], item[1]["seen"]),
                            reverse=True)[:self.capacity]
            payload = {
                "version": self.VERSION,
                "updated": time.time(),
                "half_life": self.half_life,
                "entries": [{"ip": ip, "worst": round(value["worst"], 2),
                             "hits": value["hits"], "seen": round(value["seen"], 3)}
                            for ip, value in ranked],
            }
            temporary = self.path + ".tmp"
            with open(temporary, "w") as handle:
                json.dump(payload, handle)
            if os.path.exists(self.path):
                os.remove(self.path)
            os.replace(temporary, self.path)
            self.writes += 1
            self.dirty = False
            return True
        except Exception as exc:
            self.log("reputation save failed: %s" % exc, "warn")
            return False

    def decayed(self, ip, now):
        entry = self.entries.get(ip)
        if not entry:
            return 0.0
        age = max(0.0, now - entry["seen"])
        factor = 0.5 ** (age / self.half_life)
        return entry["worst"] * factor

    def prior(self, ip, now):
        value = self.decayed(ip, now)
        if value <= 0.0:
            return 0.0
        entry = self.entries.get(ip)
        persistence = 1.0 + min(0.5, 0.1 * (entry["hits"] - 1))
        return round(min(30.0, value * 0.30 * persistence), 2)

    def record(self, ip, score, now=None):
        if score <= 0.0:
            return False
        now = now or time.time()
        entry = self.entries.get(ip)
        if entry is None:
            if len(self.entries) >= self.capacity:
                self._evict(now)
            self.entries[ip] = {"worst": score, "hits": 1, "seen": now}
            self.dirty = True
            return True
        entry["worst"] = max(score, self.decayed(ip, now))
        entry["hits"] += 1
        entry["seen"] = now
        self.dirty = True
        return True

    def _evict(self, now):
        weakest = sorted(self.entries.items(),
                         key=lambda item: (self.decayed(item[0], now), item[1]["seen"]))
        for ip, _value in weakest[:max(1, self.capacity // 8)]:
            self.entries.pop(ip, None)

    def stats(self):
        return {"entries": len(self.entries), "capacity": self.capacity,
                "writes": self.writes, "half_life_s": self.half_life}


class FanoutTracker(object):
    """
    One process, many destinations.

    A browser opening twenty connections to twenty CDN addresses is normal. A
    single process opening connections to twenty *distinct peers* it has never
    contacted before is lateral movement or a worm. The tracker keeps a bounded
    pid -> recent peer set and reports the pids that exceed the spread ceiling.
    """

    def __init__(self, window=40.0, ceiling=14, capacity=256):
        self.window = window
        self.ceiling = ceiling
        self.capacity = capacity
        self.seen = OrderedDict()
        self.tripped = 0

    def note(self, pid, peer, now):
        if not pid or not peer:
            return 0
        record = self.seen.get(pid)
        if record is None:
            if len(self.seen) >= self.capacity:
                self.seen.popitem(last=False)
            record = self.seen[pid] = {}
        record[peer] = now
        self.seen.move_to_end(pid)
        stale = [key for key, stamp in record.items() if now - stamp > self.window]
        for key in stale:
            record.pop(key, None)
        return len(record)

    def spread(self, pid):
        return len(self.seen.get(pid, ()))

    def sweep(self, now):
        """Remove pids with no fresh activity; return the currently tripped set."""
        tripped = set()
        for pid in list(self.seen.keys()):
            record = self.seen[pid]
            for key in [k for k, v in record.items() if now - v > self.window]:
                record.pop(key, None)
            if not record:
                self.seen.pop(pid, None)
            elif len(record) >= self.ceiling:
                tripped.add(pid)
        if tripped:
            self.tripped += 1
        return tripped

    def stats(self):
        return {"tracked_pids": len(self.seen), "ceiling": self.ceiling,
                "trips": self.tripped}


class Peer(object):
    """Everything we know about one remote address, in bounded memory."""

    __slots__ = ("ip", "first_seen", "last_seen", "events", "out_ports", "in_ports",
                 "cadence", "decoy_ports", "decoy_hits", "payloads", "names",
                 "score", "verdict", "reasons", "last_eval", "last_action",
                 "action_count", "peak_score", "decoy_times", "seen_codes",
                 "first_evidence_ts", "confirm_ts", "dirty", "lifecycle",
                 "fanout", "reputation")

    def __init__(self, ip):
        self.ip = ip
        self.first_seen = time.time()
        self.last_seen = self.first_seen
        self.events = deque(maxlen=RECENT_EVENT_CAP)
        self.out_ports = OrderedDict()
        self.in_ports = OrderedDict()
        self.cadence = OrderedDict()
        self.decoy_ports = OrderedDict()
        self.decoy_times = deque(maxlen=128)
        self.decoy_hits = 0
        self.payloads = {}
        self.names = OrderedDict()
        self.score = 0.0
        self.peak_score = 0.0
        self.verdict = "OBSERVE"
        self.reasons = []
        self.last_eval = 0.0
        self.last_action = 0.0
        self.action_count = 0
        # Everything this peer has ever tripped, not just what fired on the last
        # tick. A detector that fires during a burst and then ages out of its
        # window must still appear in the report -- otherwise a report taken at
        # the wrong moment reads exactly like "we never noticed".
        self.seen_codes = OrderedDict()
        self.first_evidence_ts = None
        self.confirm_ts = None
        self.dirty = True
        self.lifecycle = Lifecycle(self.first_seen)
        self.fanout = 0
        self.reputation = 0.0

    # -- ingestion -------------------------------------------------------- #
    def touch(self, ts=None):
        self.last_seen = ts or time.time()
        self.dirty = True

    def note_profile(self, name):
        if name:
            self.names[name] = self.names.get(name, 0) + 1
            self.names.move_to_end(name)
            while len(self.names) > 8:
                self.names.popitem(last=False)

    def note_conn(self, ts, direction, local_port, remote_port, state):
        self.events.append((ts, direction, local_port, remote_port, state))
        # Port maps store *recency*, not counts. Conflating the two silently
        # turns "how long ago" into "how many" and poisons every window test.
        bucket = self.out_ports if direction == "out" else self.in_ports
        port = remote_port if direction == "out" else local_port
        bucket[port] = ts
        bucket.move_to_end(port)
        while len(bucket) > 96:
            bucket.popitem(last=False)
        if direction == "out":
            series = self.cadence.get(remote_port)
            if series is None:
                series = deque(maxlen=CADENCE_CAP)
                self.cadence[remote_port] = series
                while len(self.cadence) > CADENCE_KEYS_CAP:
                    self.cadence.popitem(last=False)
            # Two sightings of the same check-in inside 120 ms are one beat, not
            # two. Without this guard a burst inflates the interval variance and
            # makes a perfectly regular beacon look jittery.
            if not series or (ts - series[-1]) >= 0.12:
                series.append(ts)
        self.touch(ts)

    def note_decoy(self, port, ts=None):
        if port is None:
            return
        ts = ts or time.time()
        self.decoy_ports[port] = ts
        self.decoy_times.append(ts)
        self.decoy_hits += 1
        self.touch(ts)
        while len(self.decoy_ports) > 64:
            self.decoy_ports.popitem(last=False)

    def note_payload(self, label):
        if label:
            self.payloads[label] = self.payloads.get(label, 0) + 1

    def note_flood(self, count, ts=None):
        """Refused decoy connections still count as hostile pressure."""
        ts = ts or time.time()
        for _ in range(int(min(count, 64))):
            self.decoy_times.append(ts)
        self.touch(ts)

    def note_fanout(self, spread, ts=None):
        if spread > self.fanout:
            self.fanout = spread
            self.touch(ts)


WEAK_CODES = frozenset({
    "LEDGER_SWEEP", "ENTROPIC_SCAN", "SUSPECT_EGRESS_PORT",
    "PROC_FANOUT", "PRIOR_OFFENCE",
})

WEAK_CAP = 40.0


def reconstruct_score(findings):
    """
    Single source of truth for the aggregation.

    Both the live scorer and `--explain` call this, so an explanation read off a
    log three days old is computed by exactly the same arithmetic that produced
    the log entry in the first place. Two implementations of one formula is how
    forensic tools start lying to their operators.

    `findings` is any iterable of mappings carrying "code" and "weight".
    """
    weak_survival = 1.0
    strong_survival = 1.0
    weak_total = 0.0
    strong_total = 0.0
    weak_codes = []
    strong_codes = []
    for finding in findings:
        code = finding.get("code", "")
        weight = clamp(float(finding.get("weight", 0.0)), 0.0, 99.0)
        mass = 1.0 - weight / 100.0
        if code in WEAK_CODES:
            weak_survival *= mass
            weak_total += weight
            weak_codes.append(code)
        else:
            strong_survival *= mass
            strong_total += weight
            strong_codes.append(code)
    weak_score = min(WEAK_CAP, 100.0 * (1.0 - weak_survival))
    strong_score = 100.0 * (1.0 - strong_survival)
    score = 100.0 * (1.0 - (1.0 - weak_score / 100.0) * strong_survival)
    return {
        "score": round(clamp(score, 0.0, 100.0), 1),
        "weak_component": round(weak_score, 1),
        "strong_component": round(strong_score, 1),
        "weak_capped": (100.0 * (1.0 - weak_survival)) > WEAK_CAP,
        "weak_codes": weak_codes,
        "strong_codes": strong_codes,
        "weak_weight_sum": round(weak_total, 1),
        "strong_weight_sum": round(strong_total, 1),
    }


class Scorer(object):
    """
    Turns bounded telemetry into a 0-100 risk score.

    Signals are split into two classes and combined with a probabilistic OR
    within each class:

      * strong signals are evidence -- a decoy hit, an exploit payload, a
        machine-perfect beacon. They may convict on their own.
      * weak signals are shape -- port spread, suspect egress, process fan-out,
        decayed reputation. They are aggregated and then *capped at WEAK_CAP*.

    The cap is the point. If weak signals were folded into the same OR as
    evidence, five of them would multiply out to roughly 76 and convict a peer
    that never did anything. Capping the aggregate below the quarantine
    threshold makes the invariant structural rather than arithmetic: however
    many weak detectors get added later, they can flag a peer for a human to
    look at, and they can never quarantine one alone.
    """

    def __init__(self, config):
        self.config = config
        self.flag_at = float(config["flag_threshold"])
        self.quarantine_at = float(config["quarantine_threshold"])

    # -- individual detectors --------------------------------------------- #
    def _detect_decoy(self, peer, now):
        if not peer.decoy_hits:
            return None
        distinct = len(peer.decoy_ports)
        weight = min(60.0 + 10.0 * (distinct - 1), 96.0)
        return ("DECOY_TOUCH", weight,
                "%d decoy hit(s) on %d port(s)" % (peer.decoy_hits, distinct))

    def _detect_payload(self, peer, now):
        if not peer.payloads:
            return None
        best_label, best_weight = None, 0.0
        for label, count in peer.payloads.items():
            base = float(PAYLOAD_WEIGHT.get(label, 20))
            if label == "empty":
                continue
            if base > best_weight:
                best_label, best_weight = label, base
        if best_label is None:
            return None
        extra = 4.0 * (len([k for k in peer.payloads if k != "empty"]) - 1)
        weight = min(best_weight + max(0.0, extra), 92.0)
        return ("EXPLOIT_REFLEX", weight, "payload classified as %s" % best_label)

    def _recent_out_ports(self, peer, now, window):
        """Port -> hit count for outbound rows inside the window, from events."""
        counts = {}
        for ts, direction, _local_port, remote_port, _state in peer.events:
            if direction == "out" and (now - ts) <= window:
                counts[remote_port] = counts.get(remote_port, 0) + 1
        return counts

    def _detect_sweep(self, peer, now):
        recent = [port for port, ts in peer.decoy_ports.items() if now - ts <= 20.0]
        if len(recent) >= 3:
            weight = min(55.0 + 8.0 * (len(recent) - 3), 95.0)
            return ("PORT_SWEEP", weight, "%d decoy ports in 20s" % len(recent))
        inbound = [port for port, ts in peer.in_ports.items() if now - ts <= 30.0]
        if len(inbound) >= 8:
            # Weak by design: a chatty loopback host can touch many local ports
            # legitimately, so this can never reach the conviction threshold alone.
            return ("LEDGER_SWEEP", min(30.0, 18.0 + 1.5 * (len(inbound) - 8)),
                    "%d local ports touched in 30s" % len(inbound))
        return None

    def _detect_beacon(self, peer, now):
        """
        Machine cadence: repeated outbound connections to one port at a period
        too regular to be human.

        The observation loop samples the kernel table at a fixed tick, so short
        periods are quantised by the sampler itself (a 0.9 s beacon seen by a
        0.5 s tick looks alternately 1.0 s and 0.5 s apart). The tolerance is
        therefore derived from the sampling model instead of being a magic
        constant: slow beacons -- what real implants use -- are measured almost
        exactly, while fast ones get a proportionally wider allowance.
        """
        tick = max(0.05, float(self.config["tick_seconds"]))
        best = None
        for remote_port, series in peer.cadence.items():
            stamps = [t for t in series if now - t <= max(self.config["window_seconds"], 120)]
            if len(stamps) < 6:
                continue
            deltas = [b - a for a, b in zip(stamps[:-1], stamps[1:]) if b > a]
            if len(deltas) < 5:
                continue
            mean = sum(deltas) / float(len(deltas))
            if not (0.1 <= mean <= 45.0):
                continue
            cv = coefficient_of_variation(deltas)
            allowed = min(0.55, 0.12 + 0.75 * tick / mean)
            if cv > allowed:
                continue
            weight = min(45.0 + (allowed - cv) * 190.0 / max(0.2, allowed), 78.0)
            if best is None or weight > best[1]:
                best = ("C2_BEACON", weight,
                        "cadence %.2fs CV=%.2f (limit %.2f) on port %d"
                        % (mean, cv, allowed, remote_port))
        return best

    def _detect_flood(self, peer, now):
        """
        Volume, from two very different sources.

        Bait traffic is unambiguous, so it gets a sensitive threshold. The raw
        ledger is full of innocuous loopback chatter, so it gets a much higher
        one -- mixing the two would let ordinary background traffic masquerade
        as a flood on a busy workstation.
        """
        window = 5.0
        decoy_rate = len([t for t in peer.decoy_times if now - t <= window]) / window
        ledger_rate = len([t for t, _d, _lp, _rp, _s in peer.events
                           if now - t <= window]) / window
        detail = "decoy %.0f/s, ledger %.0f/s" % (decoy_rate, ledger_rate)
        if decoy_rate >= 30.0 or ledger_rate >= 40.0:
            return ("CONN_FLOOD", 72.0, detail)
        if decoy_rate >= 8.0 or ledger_rate >= 20.0:
            return ("CONN_FLOOD", 50.0, detail)
        return None

    def _detect_egress_port(self, peer, now):
        hits = [port for port, ts in peer.out_ports.items()
                if port in SUSPECT_EGRESS_PORTS and (now - ts) <= 120.0]
        if not hits:
            return None
        return ("SUSPECT_EGRESS_PORT", 30.0,
                "egress to %s" % ",".join(str(p) for p in sorted(hits)[:3]))

    def _detect_entropic_scan(self, peer, now):
        """
        Horizontal probing: many destinations, almost never revisited.

        Counting distinct ports alone is useless on a real workstation -- a
        browser legitimately dials a dozen loopback services. The discriminator
        is the *revisit ratio*: reconnaissance touches each port once and
        leaves, while legitimate traffic keeps going back to the same service.
        """
        counts = self._recent_out_ports(peer, now, 30.0)
        if len(counts) < 16:
            return None
        singles = sum(1 for value in counts.values() if value == 1)
        if (singles / float(len(counts))) < 0.70:
            return None
        entropy = shannon_entropy(list(counts.values()))
        weight = min(25.0, 14.0 + 0.6 * (len(counts) - 16))
        return ("ENTROPIC_SCAN", weight,
                "%d ports, %.0f%% touched once, H=%.2f" %
                (len(counts), 100.0 * singles / len(counts), entropy))

    def _detect_fanout(self, peer, now):
        """
        One process reaching unusually many distinct peers.

        Capped at 30 like the other weak signals: a browser legitimately talks
        to a wide spread of addresses, so this may only tip a peer that already
        has other evidence against it.
        """
        if peer.fanout < 14:
            return None
        weight = min(30.0, 14.0 + 1.5 * (peer.fanout - 14))
        return ("PROC_FANOUT", weight,
                "a single process reached %d distinct peers" % peer.fanout)

    def _detect_reputation(self, peer, now):
        """
        Decayed memory of previous misbehaviour.

        Capped below the flag threshold on purpose: a repeat offender must still
        do something hostile tonight before it can be convicted again.
        """
        if peer.reputation <= 0.5:
            return None
        return ("PRIOR_OFFENCE", min(30.0, peer.reputation),
                "%.1f decayed reputation from earlier sessions" % peer.reputation)

    # -- aggregation ------------------------------------------------------ #
    def evaluate(self, peer, now):
        detectors = (self._detect_decoy, self._detect_payload, self._detect_sweep,
                     self._detect_beacon, self._detect_flood,
                     self._detect_egress_port, self._detect_entropic_scan,
                     self._detect_fanout, self._detect_reputation)
        reasons = []
        findings = []
        for detector in detectors:
            try:
                finding = detector(peer, now)
            except Exception:
                finding = None
            if not finding:
                continue
            code, weight, detail = finding
            findings.append({"code": code, "weight": weight})
            reasons.append({"code": code, "weight": round(weight, 1), "detail": detail,
                            "class": "weak" if code in WEAK_CODES else "strong"})
            peer.seen_codes[code] = peer.seen_codes.get(code, 0) + 1
            while len(peer.seen_codes) > 24:
                peer.seen_codes.popitem(last=False)

        tally = reconstruct_score(findings)
        raw = tally["score"]

        # Idle decay: hostility is a behaviour, not a brand. Stop attacking and
        # the score bleeds off, which is what keeps this from becoming a
        # permanent blacklist that quietly rots.
        idle = now - peer.last_seen
        if idle > 45.0 and peer.payloads and not reasons:
            raw *= 0.0
        elif idle > 30.0:
            raw *= max(0.0, 1.0 - (idle - 30.0) / 300.0)

        peer.score = round(clamp(raw, 0.0, 100.0), 1)
        peer.peak_score = max(peer.peak_score, peer.score)
        peer.reasons = reasons
        peer.last_eval = now
        if peer.score >= self.quarantine_at:
            peer.verdict = "QUARANTINE"
        elif peer.score >= self.flag_at:
            peer.verdict = "FLAG"
        else:
            peer.verdict = "OBSERVE"
        return peer.verdict


class Sensor(object):
    """Diffs the kernel ledger, folds decoy telemetry into peers, scores them."""

    def __init__(self, reader, honeypot, feed, namer, config, log):
        self.reader = reader
        self.honeypot = honeypot
        self.feed = feed
        self.namer = namer
        self.config = config
        self.log = log
        self.scorer = Scorer(config)
        self.peers = OrderedDict()
        self._live = {}
        self._decoy_cursor = 0
        self.listening_ports = set()
        self.local_ips = local_addresses()
        self.new_conns = 0
        self.total_conns = 0
        self.samples = 0
        self.last_snapshot = []
        self.fanout = FanoutTracker()
        self.reputation = None
        self.transitions = deque(maxlen=256)
        self.contained = set()

    # -- helpers ---------------------------------------------------------- #
    def peer(self, ip):
        record = self.peers.get(ip)
        if record is None:
            record = Peer(ip)
            self.peers[ip] = record
            self._prune_peers()
        return record

    def _prune_peers(self):
        cap = int(self.config["max_peers"])
        if len(self.peers) <= cap:
            return
        ordered = sorted(self.peers.values(), key=lambda p: p.last_seen)
        for victim in ordered[:max(1, len(ordered) - cap)]:
            self.peers.pop(victim.ip, None)

    def _direction(self, conn):
        return "in" if conn.local_port in self.listening_ports else "out"

    def _relevant(self, conn):
        if conn.state == "LISTEN":
            return False
        if conn.remote_port == 0 or conn.remote_ip in ("0.0.0.0", "::"):
            return False
        if conn.state in ("CLOSED", "DELETE"):
            return False
        return True

    # -- telemetry ingestion ---------------------------------------------- #
    def ingest_decoys(self, now):
        """Fold decoy telemetry observed by the honeypot thread into peer records."""
        if self.honeypot is None:
            return
        batch = self.honeypot.drain()
        if not batch:
            return
        for ip, entry in batch:
            record = self.peer(ip)
            if entry["ports"] or entry["payloads"] or entry["floods"]:
                if record.first_evidence_ts is None:
                    stamps = [ts for _port, ts in entry["ports"]]
                    record.first_evidence_ts = min(stamps) if stamps else now
            for port, ts in entry["ports"]:
                record.note_decoy(port, ts)
            for label in entry["payloads"]:
                record.note_payload(label)
            if entry["floods"]:
                record.note_flood(entry["floods"])

    def scan(self, now, name_budget=6):
        snapshot = self.reader.snapshot()
        self.last_snapshot = snapshot
        self.listening_ports = set(c.local_port for c in snapshot if c.state == "LISTEN")
        current = {}
        for conn in snapshot:
            if not self._relevant(conn):
                continue
            current[conn.key()] = conn
        fresh = [conn for key, conn in current.items() if key not in self._live]
        self._live = current
        self.new_conns = len(fresh)
        self.total_conns = len(current)
        self.samples += 1
        for conn in fresh:
            record = self.peer(human_ip(conn.remote_ip))
            record.note_conn(now, self._direction(conn), conn.local_port,
                             conn.remote_port, conn.state)
            if conn.pid and name_budget > 0 and not self.namer.known(conn.pid):
                # Process attribution is the single most expensive per-row call
                # (OpenProcess + QueryFullProcessImageNameW). Cap it per tick so
                # a burst of connections can never turn into a CPU spike.
                name_budget -= 1
                record.note_profile(self.namer.name(conn.pid))
            elif conn.pid:
                record.note_profile(self.namer.name(conn.pid))
        self._watch_fanout(current, fresh, now)
        return fresh

    def _watch_fanout(self, current, fresh, now):
        for conn in fresh:
            if conn.pid:
                self.fanout.note(conn.pid, human_ip(conn.remote_ip), now)
        tripped = self.fanout.sweep(now)
        if not tripped:
            return
        for conn in current.values():
            if conn.pid in tripped:
                spread = self.fanout.spread(conn.pid)
                self.peer(human_ip(conn.remote_ip)).note_fanout(spread, now)

    def evaluate(self, now):
        """
        Score live peers, advance their lifecycle, and return state transitions.

        Peers with no new telemetry are skipped and re-scored on a slow rotation,
        because recomputing every detector for every peer on every tick is the
        biggest avoidable cost in the loop -- and on a host that has been up for
        a while, most peers are idle.
        """
        transitions = []
        rotation = 5.0
        flag_at = self.scorer.flag_at
        hostile_at = self.scorer.quarantine_at
        for record in list(self.peers.values()):
            if not record.dirty and (now - record.last_eval) < rotation:
                continue
            record.dirty = False
            if self.reputation is not None:
                record.reputation = self.reputation.prior(record.ip, now)
            self.scorer.evaluate(record, now)
            change = record.lifecycle.advance(
                now, record.score, flag_at, hostile_at,
                contained=record.ip in self.contained,
                idle=now - record.last_seen)
            if change:
                self.transitions.append((round(now, 3), record.ip,
                                         change[0], change[1], change[2]))
                transitions.append((record,) + change)
        return transitions

    # -- reporting -------------------------------------------------------- #
    def top_peers(self, limit=6):
        ranked = sorted(self.peers.values(), key=lambda p: (-p.score, -p.last_seen))
        return [p for p in ranked if p.score > 0][:limit]

    def snapshot_report(self):
        peers = []
        for record in sorted(self.peers.values(), key=lambda p: -p.score):
            if record.score <= 0 and not record.decoy_hits:
                continue
            peers.append({
                "ip": record.ip,
                "score": record.score,
                "peak": record.peak_score,
                "verdict": record.verdict,
                "decoy_hits": record.decoy_hits,
                "decoy_ports": sorted(p for p in record.decoy_ports.keys()
                                      if isinstance(p, int)),
                "payloads": dict(record.payloads),
                "connections": len(record.events),
                "reasons": record.reasons,
                "seen_codes": list(record.seen_codes.keys()),
                "lifecycle": record.lifecycle.state,
                "lifecycle_trail": [{"from": a, "to": b, "why": c}
                                    for _t, a, b, c in record.lifecycle.trail],
                "reputation": record.reputation,
                "fanout": record.fanout,
                "processes": list(record.names.keys())[:4],
                "first_evidence_ts": record.first_evidence_ts,
                "confirm_ts": record.confirm_ts,
                "telemetry": {
                    "events": len(record.events),
                    "in_ports": len(record.in_ports),
                    "out_ports": len(record.out_ports),
                    "cadence": dict((str(port), len(series))
                                    for port, series in list(record.cadence.items())[:5]),
                },
            })
        return peers


# --------------------------------------------------------------------------- #
#  Trust matrix.  Structural immunity, checked before *every* action.
# --------------------------------------------------------------------------- #


class TrustMatrix(object):
    def __init__(self, allowlist, allow_private=False, gateway=None, nameservers=None,
                 local_ips=None):
        self.allowlist = set()
        for item in allowlist or []:
            try:
                self.allowlist.add(str(ip_address(item)))
            except Exception:
                pass
        self.allow_private = allow_private
        self.gateway = gateway
        self.nameservers = set(nameservers or [])
        self.local_ips = set(local_ips or local_addresses())

    def why_protected(self, ip):
        """Return a reason string if this address must never be acted upon."""
        try:
            parsed = ip_address(ip)
        except Exception:
            return "unparseable"
        if parsed.is_loopback:
            return "loopback"
        if str(parsed) in self.local_ips:
            return "self"
        for net in RESERVED_NETS:
            if parsed in net:
                return "reserved-space"
        if str(parsed) in self.allowlist:
            return "allowlist"
        if self.gateway and str(parsed) == self.gateway:
            return "gateway"
        if str(parsed) in self.nameservers:
            return "nameserver"
        if not self.allow_private:
            for net in PRIVATE_NETS:
                if parsed in net:
                    return "private-lan"
        return None

    def actionable(self, ip):
        return self.why_protected(ip) is None


# --------------------------------------------------------------------------- #
#  Responder.  The only component allowed to touch the host firewall, and the
#  only component written on the assumption that it will one day be wrong.
# --------------------------------------------------------------------------- #

RULE_TAG_PREFIX = "DEADBOLT-SENTINEL"


class Rule(object):
    __slots__ = ("ip", "tag", "backend", "created", "expires", "applied", "argv", "command", "reason")

    def __init__(self, ip, tag, backend, created, expires, argv, reason=""):
        self.ip = ip
        self.tag = tag
        self.backend = backend
        self.created = created
        self.expires = expires
        self.argv = argv
        self.command = " ".join(argv) if argv else ""
        self.applied = False
        self.reason = reason

    def as_dict(self):
        return {"ip": self.ip, "tag": self.tag, "backend": self.backend,
                "created": round(self.created, 3), "expires": round(self.expires, 3),
                "applied": self.applied, "command": self.command}


class Responder(object):
    """
    Enforcement tier with deliberately boring failure modes:

      * `observe`  - default. Records nothing, runs nothing. The engine is a
                     sensor and only a sensor until explicitly armed.
      * `simulate` - builds the exact argv it *would* run and journals it.
                     Zero OS side effects. This is what `--dry-run` gives you.
      * `stub`     - journals rules into an in-memory table for verification.
      * `netsh` / `iptables` / `pfctl` - real host firewall writes, always
                     tagged, always TTL'd, always journaled, always purgeable.

    Invariants: bounded rule count, bounded action rate, no shell, every
    subprocess has a timeout, three consecutive backend failures disarm the
    enforcer permanently for the session and hand control back to the sensor.
    """

    def __init__(self, config, feed, trust, log, backend="observe"):
        self.config = config
        self.feed = feed
        self.trust = trust
        self.log = log
        self.backend = backend if backend else config["enforcement"]["mode"]
        self.ttl = float(config["enforcement"]["ttl_seconds"])
        self.max_rules = int(config["enforcement"]["max_rules"])
        self.max_actions = int(config["enforcement"]["max_actions_per_min"])
        self.rules = OrderedDict()
        self.failures = 0
        self.actions = 0
        self._action_window = deque(maxlen=256)
        self.journal_path = os.path.join(state_dir(), "journal.json")
        self.enabled = self.backend not in ("observe",)
        self.purged = 0
        self.stub_table = {}
        self.disarmed = False
        self.anchor_path = os.path.join(state_dir(), "pf.deadbolt")

    # -- helpers ---------------------------------------------------------- #
    def _rate_ok(self):
        now = time.monotonic()
        self._action_window.append(now)
        recent = len([t for t in self._action_window if now - t <= 60.0])
        return recent <= self.max_actions

    def _execute(self, argv):
        return _run_argv_code(argv, timeout=8.0)

    def _build(self, ip):
        tag = "%s-%s" % (RULE_TAG_PREFIX, hashlib.sha1(ip.encode("utf-8")).hexdigest()[:10])
        backend = self.backend
        if backend == "netsh":
            argv = ["netsh", "advfirewall", "firewall", "add", "rule",
                    "name=%s" % tag, "dir=in", "action=block",
                    "remoteip=%s" % ip, "enable=yes", "profile=any"]
        elif backend == "iptables":
            argv = ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP",
                    "-m", "comment", "--comment", tag]
        elif backend == "pfctl":
            argv = ["pfctl", "-a", "deadbolt", "-f", self.anchor_path]
        else:
            argv = []
        return tag, argv

    def _delete_argv(self, rule):
        if rule.backend == "netsh":
            return ["netsh", "advfirewall", "firewall", "delete", "rule",
                    "name=%s" % rule.tag]
        if rule.backend == "iptables":
            return ["iptables", "-D", "INPUT", "-s", rule.ip, "-j", "DROP",
                    "-m", "comment", "--comment", rule.tag]
        if rule.backend == "pfctl":
            return ["pfctl", "-a", "deadbolt", "-f", self.anchor_path]
        return []

    # -- journal ---------------------------------------------------------- #
    def load_journal(self):
        try:
            if not os.path.isfile(self.journal_path):
                return []
            with open(self.journal_path, "r") as handle:
                payload = json.load(handle)
            return payload.get("rules", [])
        except Exception:
            return []

    def _write_journal(self):
        try:
            payload = {
                "version": 1,
                "backend": self.backend,
                "updated": time.time(),
                "rules": [r.as_dict() for r in self.rules.values() if r.applied],
            }
            tmp = self.journal_path + ".tmp"
            with open(tmp, "w") as handle:
                json.dump(payload, handle, indent=2)
            if os.path.exists(self.journal_path):
                os.remove(self.journal_path)
            os.replace(tmp, self.journal_path)
        except Exception as exc:
            self.log("journal write failed: %s" % exc, "warn")

    def recover_stale(self):
        """Remove rules a previous run failed to clean up."""
        stale = self.load_journal()
        if not stale:
            return 0
        removed = 0
        for entry in stale:
            try:
                rule = Rule(entry.get("ip", ""), entry.get("tag", ""),
                            entry.get("backend", ""), 0, 0, [])
                rule.applied = True
                if rule.backend in ("netsh", "iptables") and rule.ip:
                    if self._execute(self._delete_argv(rule)) == 0:
                        removed += 1
            except Exception:
                continue
        self.rules.clear()
        self._write_journal()
        if removed:
            self.feed.push(Event("STALE_RULES_PURGED", "good",
                                 detail="recovered %d orphaned rule(s) from a previous run"
                                        % removed, source="enforcer"))
        return removed

    # -- actions ---------------------------------------------------------- #
    def quarantine(self, ip, reason="", score=0.0):
        why = self.trust.why_protected(ip)
        if why:
            self.feed.push(Event("ACTION_REFUSED", "notice", peer=ip,
                                 detail="structurally protected (%s) - observation only" % why,
                                 source="enforcer"))
            return None
        if not self.enabled or self.disarmed:
            return None
        if ip in self.rules:
            return self.rules[ip]
        if len(self.rules) >= self.max_rules:
            oldest = next(iter(self.rules.values()))
            self.release(oldest.ip)
        if not self._rate_ok():
            self.feed.push(Event("ACTION_THROTTLED", "warn", peer=ip,
                                 detail="action rate ceiling reached", source="enforcer"))
            return None
        if self.backend in ("netsh", "iptables", "pfctl") and \
                self.config["enforcement"].get("require_elevation", True) and not is_elevated():
            self.feed.push(Event("ACTION_REFUSED", "warn", peer=ip,
                                 detail="enforcement needs administrator/root; staying in observe",
                                 source="enforcer"))
            self.backend = "simulate"
            return None

        now = time.time()
        tag, argv = self._build(ip)
        rule = Rule(ip, tag, self.backend, now, now + self.ttl, argv, reason)
        self.actions += 1

        if self.backend == "simulate":
            rule.applied = False
            self.rules[ip] = rule
            self.feed.push(Event("QUARANTINE_PLANNED", "warn", peer=ip,
                                 detail=rule.command, source="enforcer"))
            return rule

        if self.backend == "stub":
            rule.applied = True
            self.stub_table[ip] = tag
            self.rules[ip] = rule
            self._write_journal()
            self.feed.push(Event("QUARANTINE_APPLIED", "crit", peer=ip,
                                 detail="stub backend: %s" % tag, source="enforcer"))
            return rule

        if self.backend == "pfctl":
            self.stub_table[ip] = tag
            self._write_firewall_anchor()
            code = self._execute(argv)
        else:
            code = self._execute(argv)

        if code != 0:
            self.failures += 1
            self.feed.push(Event("ENFORCE_FAILED", "crit", peer=ip,
                                 detail="backend rc=%s on %s" % (code, argv[0]),
                                 source="enforcer"))
            if self.failures >= 3:
                self.disarmed = True
                self.feed.push(Event("ENFORCER_DISARMED", "crit",
                                     detail="3 backend failures - enforcement disabled, sensor only",
                                     source="enforcer"))
                self.log("enforcer disarmed after 3 backend failures", "crit")
            return None

        self.failures = 0
        rule.applied = True
        self.rules[ip] = rule
        if self.backend == "pfctl":
            self.stub_table[ip] = tag
            self._write_firewall_anchor()
        self._write_journal()
        self.feed.push(Event("QUARANTINE_APPLIED", "crit", peer=ip,
                             detail="score %.1f - %s (ttl %ds)" % (score, reason, int(self.ttl)),
                             source="enforcer"))
        return rule

    def _write_firewall_anchor(self):
        try:
            with open(self.anchor_path, "w") as handle:
                handle.write("# DEADBOLT SENTINEL managed anchor. Do not edit.\n")
                for ip in self.stub_table:
                    handle.write("block drop quick from %s to any\n" % ip)
        except Exception as exc:
            self.log("anchor write failed: %s" % exc, "warn")

    def release(self, ip):
        rule = self.rules.pop(ip, None)
        self.stub_table.pop(ip, None)
        if rule is None:
            return False
        try:
            if rule.applied and rule.backend in ("netsh", "iptables"):
                self._execute(self._delete_argv(rule))
            elif rule.backend == "pfctl":
                self._write_firewall_anchor()
                self._execute(self._delete_argv(rule))
        except Exception as exc:
            self.log("release failed for %s: %s" % (ip, exc), "warn")
        self._write_journal()
        self.feed.push(Event("QUARANTINE_RELEASED", "notice", peer=ip,
                             detail="rule expired or withdrawn", source="enforcer"))
        return True

    def purge_all(self, reason="shutdown"):
        """Unconditionally drop every rule this process owns."""
        removed = 0
        for ip in list(self.rules.keys()):
            if self.release(ip):
                removed += 1
        # Belt and braces: sweep the journal for anything the map lost.
        for entry in self.load_journal():
            try:
                rule = Rule(entry.get("ip", ""), entry.get("tag", ""),
                            entry.get("backend", ""), 0, 0, [])
                if rule.backend in ("netsh", "iptables") and rule.ip:
                    self._execute(self._delete_argv(rule))
            except Exception:
                continue
        self.rules.clear()
        self.stub_table.clear()
        self._write_journal()
        self.purged += removed
        if removed:
            self.log("purged %d rule(s) via %s" % (removed, reason), "notice")
        return removed

    def expire(self, now=None):
        now = now or time.time()
        for ip, rule in list(self.rules.items()):
            if rule.expires and now >= rule.expires:
                self.release(ip)

    def stats(self):
        return {
            "backend": self.backend,
            "armed": bool(self.enabled and not self.disarmed),
            "active_rules": len(self.rules),
            "actions": self.actions,
            "purged": self.purged,
            "failures": self.failures,
            "disarmed": self.disarmed,
            "rules": [r.as_dict() for r in self.rules.values()],
        }


def _run_argv_code(argv, timeout=8.0):
    """Execute argv (never a shell string) and return the exit code."""
    if not argv:
        return 0
    try:
        kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "timeout": timeout}
        if IS_WINDOWS:
            info = subprocess.STARTUPINFO()
            info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            kwargs["startupinfo"] = info
            kwargs["creationflags"] = 0x08000000
        proc = subprocess.run(argv, **kwargs)
        return int(proc.returncode)
    except Exception:
        return -1


# --------------------------------------------------------------------------- #
#  Guardian.  The part of the design that assumes the rest of it is buggy.
# --------------------------------------------------------------------------- #


class Guardian(object):
    """
    Watchdog over our own footprint.

    Trips (and exits the process) if average CPU, resident memory, or per-tick
    wall time stay over budget. Before exiting it hands control to `on_trip`,
    whose only job is to purge enforcement state. It is deliberately simple:
    five consecutive over-budget samples, no cleverness.
    """

    def __init__(self, config, feed, on_trip=None):
        guardian_cfg = config["guardian"]
        self.cpu_budget = float(guardian_cfg["cpu_budget_pct"])
        self.rss_budget = float(guardian_cfg["rss_budget_mb"]) * 1024 * 1024
        self.tick_budget = float(guardian_cfg["max_tick_seconds"])
        self.max_strikes = int(guardian_cfg["strikes"])
        self.feed = feed
        self.on_trip = on_trip
        self.cpu_pct = 0.0
        self.cpu_avg = 0.0
        self.cpu_warm = 0.0
        self.rss_bytes = own_rss_bytes()
        self.tick_seconds = 0.0
        self.strikes = 0
        self.tripped = False
        self.trip_reason = ""
        self.cpu_history = deque(maxlen=10)
        self.cpu_ema = None
        self.warmup = 6
        self._last_cpu = time.process_time()
        self._last_wall = time.monotonic()
        self.samples = 0

    def observe(self, tick_elapsed):
        now_wall = time.monotonic()
        now_cpu = time.process_time()
        wall_delta = max(1e-6, now_wall - self._last_wall)
        instant_cpu = 100.0 * (now_cpu - self._last_cpu) / wall_delta
        self._last_cpu, self._last_wall = now_cpu, now_wall

        # Start-up cost (interpreter warm-up, first snapshots, page faults) is
        # reported for information and then discarded. It must not seed the
        # moving average either: an EMA that starts at "import everything" takes
        # ten samples to forget it, which is long enough to make an idle process
        # look busy and busy-looking processes trip their own watchdog.
        if self.samples < self.warmup:
            self.cpu_ema = None
            self.sample(instant_cpu, own_rss_bytes(), tick_elapsed)
            return
        self.cpu_ema = instant_cpu if self.cpu_ema is None else (
            self.cpu_ema * 0.7 + instant_cpu * 0.3)
        self.sample(self.cpu_ema, own_rss_bytes(), tick_elapsed)

    def sample(self, cpu_pct, rss_bytes, tick_elapsed):
        """Budget arithmetic, separated from measurement so it can be verified."""
        self.cpu_pct = cpu_pct
        self.rss_bytes = rss_bytes
        self.tick_seconds = tick_elapsed
        self.samples += 1

        # Interpreter start-up, first snapshots and page warm-up all cost far
        # more than steady state. Judging the process during that window would
        # make it commit suicide on launch, so those samples are recorded for
        # reporting but never enter the rolling average that decides its fate.
        if self.samples <= self.warmup:
            self.cpu_warm = cpu_pct
            return
        self.cpu_history.append(cpu_pct)
        average = sum(self.cpu_history) / float(len(self.cpu_history))
        self.cpu_avg = average

        over = []
        if average > self.cpu_budget:
            over.append("cpu avg %.1f%%>%.1f%%" % (average, self.cpu_budget))
        if self.rss_bytes > self.rss_budget:
            over.append("rss %s>%s" % (fmt_bytes(self.rss_bytes), fmt_bytes(self.rss_budget)))
        if tick_elapsed > self.tick_budget:
            over.append("tick %.1fs>%.1fs" % (tick_elapsed, self.tick_budget))

        if over:
            self.strikes += 1
            if self.strikes >= self.max_strikes:
                self.trip("; ".join(over))
        else:
            self.strikes = max(0, self.strikes - 1)

    def trip(self, reason):
        if self.tripped:
            return
        self.tripped = True
        self.trip_reason = reason
        self.feed.push(Event("FAIL_SAFE_EXIT", "crit",
                             detail="resource budget exceeded (%s) - rolling back and exiting"
                                    % reason, source="guardian"))
        try:
            if self.on_trip:
                self.on_trip()
        except Exception:
            pass

    def snapshot(self):
        return {
            "cpu_pct": round(self.cpu_pct, 2),
            "cpu_avg_pct": round(self.cpu_avg, 2),
            "cpu_startup_pct": round(self.cpu_warm, 2),
            "rss_bytes": self.rss_bytes,
            "rss_mb": round(self.rss_bytes / (1024.0 * 1024.0), 1),
            "tick_seconds": round(self.tick_seconds, 3),
            "strikes": self.strikes,
            "tripped": self.tripped,
            "reason": self.trip_reason,
            "cpu_reliable": self.samples > self.warmup,
        }


# --------------------------------------------------------------------------- #
#  Terminal.  Truecolour ANSI where available; on Windows 7 conhost, which has
#  no VT support at all, drive the console API directly so the dashboard still
#  gets colour instead of degrading to a wall of monochrome text.
# --------------------------------------------------------------------------- #

RESET = "\x1b[0m"


def _hex_to_rgb(value):
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def seg(text, color=None, bold=False, dim=False):
    return (text, color, bold, dim)


def line_text(parts):
    return "".join(p[0] for p in parts)


def visible_len(parts):
    """Character width, counting the box glyphs we use as single cells."""
    return len(line_text(parts))


def truncate_parts(parts, width):
    """Trim a styled line to `width` display cells."""
    out = []
    remaining = width
    for text, color, bold, dim in parts:
        if remaining <= 0:
            break
        if len(text) <= remaining:
            out.append((text, color, bold, dim))
            remaining -= len(text)
        else:
            out.append((text[:remaining], color, bold, dim))
            remaining = 0
    return out


class Console(object):
    """Frame-oriented writer. Chooses VT / Win32 / plain at construction."""

    WIN32_FALLBACK = "#8A8A8A"

    def __init__(self, stream=None, force_mode=None):
        self.stream = stream or sys.stdout
        self.mode = "plain"
        self._handle = None
        self._win32_attr = {}
        self._cursor_hidden = False
        self.width, self.height = self._size()
        if force_mode in ("vt", "win32", "plain"):
            self.mode = force_mode
        else:
            self._detect()

    # -- detection -------------------------------------------------------- #
    @staticmethod
    def _size():
        try:
            size = shutil.get_terminal_size((100, 30))
            return max(40, size.columns), max(16, size.lines)
        except Exception:
            return 100, 30

    def _detect(self):
        try:
            is_tty = self.stream.isatty()
        except Exception:
            is_tty = False
        if os.environ.get("DEADBOLT_TTY") == "1":
            is_tty = True
        if not is_tty:
            self.mode = "plain"
            return
        if IS_WINDOWS and ctypes is not None:
            try:
                self._handle = ctypes.windll.kernel32.GetStdHandle(-11)
                mode = wintypes.DWORD(0)
                if ctypes.windll.kernel32.GetConsoleMode(self._handle, ctypes.byref(mode)):
                    enable_vt = 0x0004
                    if ctypes.windll.kernel32.SetConsoleMode(
                            self._handle, mode.value | enable_vt):
                        self.mode = "vt"
                        return
                self.mode = "win32"
                self._build_win32_palette()
                return
            except Exception:
                self.mode = "plain"
                return
        self.mode = "vt"

    # -- win32 plumbing --------------------------------------------------- #
    def _build_win32_palette(self):
        base = [
            (0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0),
            (0, 0, 128), (128, 0, 128), (0, 128, 128), (192, 192, 192),
            (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0),
            (0, 0, 255), (255, 0, 255), (0, 255, 255), (255, 255, 255),
        ]
        for name, hexval in PALETTE.items():
            target = _hex_to_rgb(hexval)
            best, best_distance = 7, None
            for index, rgb in enumerate(base):
                distance = sum((a - b) ** 2 for a, b in zip(rgb, target))
                if best_distance is None or distance < best_distance:
                    best, best_distance = index, distance
            self._win32_attr[name] = best
        self._win32_attr[None] = 7

    def _attr(self, color, bold, dim):
        code = self._win32_attr.get(color, 7)
        if bold:
            code |= 8
        if dim and code < 8:
            code = max(0, code - 1)
        return code

    def _w(self, text):
        if not text or self._handle is None:
            return
        try:
            buf = ctypes.create_unicode_buffer(text)
            written = wintypes.DWORD(0)
            ctypes.windll.kernel32.WriteConsoleW(
                self._handle, buf, len(text), ctypes.byref(written), None)
        except Exception:
            pass

    def _move(self, column, row):
        if self._handle is None:
            return
        try:
            class COORD(ctypes.Structure):
                _fields_ = [("X", wintypes.SHORT), ("Y", wintypes.SHORT)]
            ctypes.windll.kernel32.SetConsoleCursorPosition(
                self._handle, COORD(int(column), int(row)))
        except Exception:
            pass

    def _hide_cursor(self, hide):
        if self._handle is None or self.mode != "win32":
            return
        if hide == self._cursor_hidden:
            return
        try:
            class CONSOLE_CURSOR_INFO(ctypes.Structure):
                _fields_ = [("dwSize", wintypes.DWORD), ("bVisible", wintypes.BOOL)]
            info = CONSOLE_CURSOR_INFO()
            info.dwSize = 25
            info.bVisible = not hide
            ctypes.windll.kernel32.SetConsoleCursorInfo(self._handle, ctypes.byref(info))
            self._cursor_hidden = hide
        except Exception:
            pass

    # -- public ----------------------------------------------------------- #
    def begin(self):
        self.width, self.height = self._size()
        if self.mode == "vt":
            self.stream.write("\x1b[?1049h\x1b[?25l\x1b[2J")
        elif self.mode == "win32":
            self._hide_cursor(True)
            self._move(0, 0)
            self._w(" " * (self.width * self.height))
        try:
            self.stream.flush()
        except Exception:
            pass

    def end(self):
        if self.mode == "vt":
            self.stream.write("\x1b[?25h\x1b[?1049l" + RESET)
        elif self.mode == "win32":
            self._hide_cursor(False)
            self._move(0, 0)
            self._w("\r\n")
        try:
            self.stream.flush()
        except Exception:
            pass

    def draw(self, lines):
        """`lines` is a list of styled-line lists. Pads and clips to the window."""
        if self.mode == "plain":
            return
        self.width, self.height = self._size()
        clipped = lines[:self.height]
        if self.mode == "vt":
            chunks = ["\x1b[H"]
            for index, parts in enumerate(clipped):
                parts = truncate_parts(parts, self.width)
                for text, color, bold, dim in parts:
                    codes = []
                    if color:
                        r, g, b = _hex_to_rgb(PALETTE.get(color, self.WIN32_FALLBACK))
                        codes.append("38;2;%d;%d;%d" % (r, g, b))
                    if bold:
                        codes.append("1")
                    if dim:
                        codes.append("2")
                    chunks.append("\x1b[%sm%s%s" % (";".join(codes) or "0", text, RESET))
                chunks.append("\x1b[K")
                if index != len(clipped) - 1:
                    chunks.append("\r\n")
            chunks.append("\x1b[J")
            self.stream.write("".join(chunks))
        else:
            for row, parts in enumerate(clipped):
                self._move(0, row)
                parts = truncate_parts(parts, self.width)
                used = 0
                for text, color, bold, dim in parts:
                    try:
                        ctypes.windll.kernel32.SetConsoleTextAttribute(
                            self._handle, self._attr(color, bold, dim))
                    except Exception:
                        pass
                    self._w(text)
                    used += len(text)
                if used < self.width:
                    try:
                        ctypes.windll.kernel32.SetConsoleTextAttribute(self._handle, 7)
                    except Exception:
                        pass
                    self._w(" " * (self.width - used))
            for row in range(len(clipped), self.height):
                self._move(0, row)
                self._w(" " * self.width)
        try:
            self.stream.flush()
        except Exception:
            pass


class Dashboard(object):
    """Composes the frame. Pure function of engine state -> styled lines."""

    SPARK = "▁▂▃▄▅▆▇█"
    RADAR_BLIP = {0: "·", 1: "+", 2: "X"}

    def __init__(self, engine):
        self.engine = engine

    # -- helpers ---------------------------------------------------------- #
    @staticmethod
    def _rule(width, left="", right="", color="dim"):
        left_txt = " %s " % left if left else ""
        right_txt = " %s " % right if right else ""
        fill = max(0, width - len(left_txt) - len(right_txt) - 2)
        return [seg("─", color), seg(left_txt, "steel", dim=True),
                seg("─" * fill, color), seg(right_txt, "steel", dim=True), seg("─", color)]

    def _bar(self, fraction, width, color):
        filled = int(clamp(fraction, 0.0, 1.0) * width)
        return [seg("█" * filled, color), seg("░" * (width - filled), "dim")]

    def _radar(self, height, width):
        peers = self.engine.sensor.top_peers(limit=14)
        sweep = (time.time() * 1.2) % (2 * math.pi)
        rows = []
        radius_y = max(3, height // 2)
        radius_x = max(6, min(width // 2 - 2, radius_y * 2))
        grid = [[" "] * (radius_x * 2 + 1) for _ in range(radius_y * 2 + 1)]
        cy, cx = radius_y, radius_x
        for ry in range(-radius_y, radius_y + 1):
            steps = int(radius_x * math.sqrt(max(0.0, 1 - (float(ry) / radius_y) ** 2)))
            if steps > 0:
                grid[cy + ry][cx - steps] = "·"
                grid[cy + ry][cx + steps] = "·"
        for rx in range(-radius_x, radius_x + 1):
            steps = int(radius_y * math.sqrt(max(0.0, 1 - (float(rx) / radius_x) ** 2)))
            if steps > 0:
                grid[cy - steps][cx + rx] = "·"
                grid[cy + steps][cx + rx] = "·"
        # sweep arm
        for step in range(1, radius_x + 1):
            ratio = step / float(radius_x)
            px = int(round(math.cos(sweep) * step))
            py = int(round(math.sin(sweep) * step * radius_y / float(radius_x)))
            if 0 <= cy + py < len(grid) and 0 <= cx + px < len(grid[0]):
                grid[cy + py][cx + px] = "|" if ratio < 0.9 else "/"
        blips = {}
        for peer in peers:
            digest = int(hashlib.md5(peer.ip.encode("utf-8")).hexdigest()[:6], 16)
            angle = (digest % 360) * math.pi / 180.0
            reach = 0.35 + 0.62 * (peer.score / 100.0)
            px = int(round(math.cos(angle) * radius_x * reach))
            py = int(round(math.sin(angle) * radius_y * reach))
            band = 2 if peer.verdict == "QUARANTINE" else (1 if peer.verdict == "FLAG" else 0)
            if 0 <= cy + py < len(grid) and 0 <= cx + px < len(grid[0]):
                grid[cy + py][cx + px] = self.RADAR_BLIP[band]
                blips[(cy + py, cx + px)] = band
        for ry, row in enumerate(grid):
            parts = []
            for rx, char in enumerate(row):
                band = blips.get((ry, rx))
                if band is not None:
                    parts.append(seg(char, "alert" if band == 2 else ("amber" if band == 1 else "cyan"), bold=band == 2))
                elif char == "|" or char == "/":
                    parts.append(seg(char, "cyan", dim=True))
                elif char == "·":
                    parts.append(seg(char, "dim"))
                else:
                    parts.append(seg(" ", None))
            rows.append(parts)
        return rows

    def _feed_lines(self, height, width):
        items = self.engine.feed.recent(height)
        rows = []
        for event in items:
            color = SEV_COLOR.get(event.severity, "steel")
            peer = event.peer or "-"
            body = "%s %-11s %-15s %s" % (event.stamp(), event.kind[:11], peer[:15], event.detail)
            rows.append([seg(body[:width], color)])
        while len(rows) < height:
            rows.append([seg("", None)])
        return rows[:height]

    def _sparkline(self, width):
        series = list(self.engine.history)[-width:]
        if not series:
            return [seg("·" * width, "dim")]
        peak = max(1, max(series))
        chars = []
        for value in series:
            index = int(round((value / float(peak)) * (len(self.SPARK) - 1)))
            chars.append(self.SPARK[clamp(index, 0, len(self.SPARK) - 1)])
        pad = " " * max(0, width - len(chars))
        return [seg(pad, None), seg("".join(chars), "cyan")]

    def _peer_table(self, height, width):
        peers = self.engine.sensor.top_peers(limit=height)
        rows = []
        for peer in peers:
            color = {"QUARANTINE": "alert", "FLAG": "amber"}.get(peer.verdict, "steel")
            process = next(iter(peer.names.keys()), "-")[:16]
            code = peer.reasons[0]["code"] if peer.reasons else "-"
            rows.append([
                seg("%-16s" % peer.ip[:16], "bone"),
                seg("%5.1f " % peer.score, color, bold=peer.verdict == "QUARANTINE"),
                seg("%-10s" % peer.verdict, color),
                seg("%-18s" % code[:18], "dim"),
                seg(process, "dim"),
            ])
        while len(rows) < height:
            rows.append([seg("", None)])
        return rows[:height]

    # -- frame ------------------------------------------------------------ #
    def frame(self):
        engine = self.engine
        width, height = engine.console.width, engine.console.height
        guardian = engine.guardian.snapshot()
        responder = engine.responder.stats()
        counters = engine.feed.counters

        mode_color = {"observe": "cyan", "simulate": "amber", "stub": "violet"}.get(
            responder["backend"], "alert")
        mode_label = responder["backend"].upper()
        if responder["backend"] in ("netsh", "iptables", "pfctl"):
            mode_label = "ENFORCE:" + mode_label

        lines = []
        brand = [seg("▓█ ", "dim"), seg(WORDMARK[0], "bone", bold=True),
                 seg("▮", "alert", bold=True), seg(WORDMARK[1], "cyan", bold=True),
                 seg(" █▓", "dim")]
        right = [seg(" ", None), seg(mode_label, mode_color, bold=True), seg(" ", None),
                 seg(fmt_duration(time.time() - engine.started_at), "steel"),
                 seg(" ", None)]
        gap = max(1, width - visible_len(brand) - visible_len(right))
        lines.append(brand + [seg(" " * gap, None)] + right)

        stats_line = (" peers %d  conns %d  new %d  decoys %d  events %d "
                      % (len(engine.sensor.peers), engine.sensor.total_conns,
                         engine.sensor.new_conns, len(engine.honeypot.active_ports),
                         counters["total"]))
        lines.append([seg(stats_line[:width], "steel", dim=True)])

        left_width = max(30, min(44, width // 3))
        right_width = max(20, width - left_width - 3)
        radar_height = max(7, min(13, height - 12))
        radar_rows = self._radar(radar_height, left_width)
        feed_rows = self._feed_lines(radar_height + 1, right_width)

        header_left = self._rule(left_width, "RADAR")
        header_right = self._rule(right_width, "THREAT FEED")
        lines.append(header_left + [seg(" ", None)] + header_right)
        for index in range(radar_height):
            left = radar_rows[index] if index < len(radar_rows) else [seg("", None)]
            left = left + [seg(" " * max(0, left_width - visible_len(left)), None)]
            right = feed_rows[index] if index < len(feed_rows) else [seg("", None)]
            right = truncate_parts(right, right_width)
            right = right + [seg(" " * max(0, right_width - visible_len(right)), None)]
            lines.append(left + [seg(" ", None)] + right)

        lines.append(self._rule(left_width, "TELEMETRY") + [seg(" ", None)]
                     + self._rule(right_width, "PEERS"))

        cpu_fraction = guardian["cpu_pct"] / max(0.001, engine.config["guardian"]["cpu_budget_pct"])
        rss_mb = guardian["rss_mb"]
        rss_fraction = rss_mb / max(1.0, engine.config["guardian"]["rss_budget_mb"])
        telemetry = [
            [seg(" cpu ", "dim"), seg("%5.2f%% " % guardian["cpu_pct"], "lime" if cpu_fraction < 0.5 else "amber")],
            self._bar(cpu_fraction, max(4, left_width - 26), "lime" if cpu_fraction < 0.5 else "amber"),
            [seg(" rss ", "dim"), seg(" %5.1fMB " % rss_mb, "lime" if rss_fraction < 0.5 else "amber")],
            self._bar(rss_fraction, max(4, left_width - 26), "lime" if rss_fraction < 0.5 else "amber"),
            [seg(" rules ", "dim"), seg(str(responder["active_rules"]), "steel")],
        ]
        peer_rows = self._peer_table(radar_height + 1, right_width)
        for index in range(len(telemetry)):
            left = truncate_parts(telemetry[index], left_width)
            left = left + [seg(" " * max(0, left_width - visible_len(left)), None)]
            right = peer_rows[index] if index < len(peer_rows) else [seg("", None)]
            right = truncate_parts(right, right_width)
            right = right + [seg(" " * max(0, right_width - visible_len(right)), None)]
            lines.append(left + [seg(" ", None)] + right)

        lines.append([seg(" conn/s ", "dim")] + self._sparkline(max(10, width - 10)))

        footer = (" [q] quit   [p] purge rules   [r] radar reset   "
                  "[c] cycle courts   press [h] help")
        lines.append([seg(footer[:width], "dim")])
        return lines[:height]


# --------------------------------------------------------------------------- #
#  Engine
# --------------------------------------------------------------------------- #


class Engine(object):
    """Wires the sensor to the enforcer and keeps the loop honest."""

    def __init__(self, config, options):
        self.config = config
        self.options = options
        self.started_at = time.time()
        self.feed = Feed()
        self.reader = NetTableReader()
        self.namer = ProcessNamer()
        self.log_target = options.log
        self.verbose = bool(options.verbose)
        self.console = Console(force_mode=options.tty_mode)
        self.history = deque(maxlen=160)
        self.exit_code = 0
        self.ticks = 0
        self.errors = 0
        self._stop = threading.Event()
        self._termios_state = None

        decoy_ports = [] if options.no_decoy else list(config["decoy_ports"])
        self.honeypot = Honeypot(decoy_ports, self.feed, bind_ip=config["decoy_bind"],
                                 max_conns=int(config["decoy_max_conns"]))
        self.sensor = Sensor(self.reader, self.honeypot, self.feed, self.namer,
                             config, self.log)
        gateway = default_gateway()
        nameservers = dns_servers()
        self.trust = TrustMatrix(config["allowlist"], config["allow_private_peers"],
                                 gateway=gateway, nameservers=nameservers,
                                 local_ips=self.sensor.local_ips)
        self.responder = Responder(config, self.feed, self.trust, self.log,
                                   backend=options.backend)
        self.guardian = Guardian(config, self.feed, on_trip=self._fail_safe)
        self.dashboard = Dashboard(self)
        self.panic_file = os.path.join(state_dir(), "panic.flag")
        self.last_reputation_flush = time.time()
        self.reputation = None
        self.event_log = None
        log_path = config.get("event_log")
        if log_path:
            self.event_log = EventLog(
                log_path,
                max_bytes=int(config.get("event_log_max_mb", 8)) * 1024 * 1024,
                log=self.log)
            self.feed.on_event = self.event_log.submit
            self.event_log.record({
                "t": round(time.time(), 3), "kind": "session_start",
                "version": VERSION, "backend": options.backend,
                "decoy_ports": [] if options.no_decoy else list(config["decoy_ports"]),
                "pid": os.getpid(), "platform": platform.platform(),
            })
        if config.get("remember_peers", True):
            self.reputation = ReputationStore(
                os.path.join(state_dir(), "reputation.json"), log=self.log)
            loaded = self.reputation.load()
            self.sensor.reputation = self.reputation
            if loaded:
                self.feed.push(Event("REPUTATION_LOADED", "notice",
                                     detail="%d remembered peer(s) restored"
                                            % loaded, source="engine"))

    # -- logging ---------------------------------------------------------- #
    def log(self, message, level="info"):
        stamps = time.strftime("%Y-%m-%dT%H:%M:%S")
        text = "%s [%s] %s\n" % (stamps, level.upper(), message)
        try:
            if self.log_target:
                with open(self.log_target, "a") as handle:
                    handle.write(text)
            elif self.verbose:
                sys.stderr.write(text)
                sys.stderr.flush()
        except Exception:
            pass

    # -- lifecycle -------------------------------------------------------- #
    def _fail_safe(self):
        """Called by the guardian when we have misbehaved. Roll back, then die."""
        self.log("FAIL-SAFE: %s" % self.guardian.trip_reason, "crit")
        try:
            self.responder.purge_all("guardian")
        except Exception:
            pass
        self._stop.set()

    def _install_signals(self):
        def handler(signum, _frame):
            self.log("signal %s received - graceful shutdown" % signum, "notice")
            self._stop.set()

        for name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, handler)
            except Exception:
                pass
        atexit.register(self.cleanup)

    def _enter_cbreak(self):
        if IS_WINDOWS:
            return
        try:
            import termios
            import tty
            if sys.stdin.isatty():
                self._termios_state = termios.tcgetattr(sys.stdin)
                tty.setcbreak(sys.stdin.fileno())
        except Exception:
            self._termios_state = None

    def _leave_cbreak(self):
        if not self._termios_state:
            return
        try:
            import termios
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self._termios_state)
        except Exception:
            pass
        self._termios_state = None

    def _poll_keys(self):
        keys = []
        try:
            if IS_WINDOWS:
                import msvcrt
                while msvcrt.kbhit():
                    keys.append(msvcrt.getwch())
            else:
                import select
                while select.select([sys.stdin], [], [], 0)[0]:
                    keys.append(sys.stdin.read(1))
        except Exception:
            pass
        return keys

    def cleanup(self):
        try:
            if self.event_log is not None:
                self.event_log.record({
                    "t": round(time.time(), 3), "kind": "session_end",
                    "ticks": self.ticks, "errors": self.errors,
                    "rules_active": len(self.responder.rules)})
                self.event_log.close()
        except Exception as exc:
            self.log("event log close failed: %s" % exc, "warn")
        try:
            if self.reputation is not None:
                self.reputation.save()
        except Exception as exc:
            self.log("reputation flush on shutdown failed: %s" % exc, "warn")
        try:
            self.responder.purge_all("shutdown")
        except Exception as exc:
            self.log("purge on shutdown failed: %s" % exc, "crit")
        try:
            self.honeypot.stop()
        except Exception:
            pass
        try:
            self._leave_cbreak()
        except Exception:
            pass
        try:
            if self.console.mode != "plain":
                self.console.end()
        except Exception:
            pass

    # -- one iteration ---------------------------------------------------- #
    def tick(self):
        now = time.time()
        self.sensor.ingest_decoys(now)
        self.sensor.scan(now)
        self.sensor.contained = set(self.responder.rules.keys())
        for record, previous, state, reason in self.sensor.evaluate(now):
            self._on_transition(record, previous, state, reason, now)
        self.responder.expire(now)
        self._persist_reputation(now)
        if self.event_log is not None:
            self.event_log.flush()
        self.history.append(self.sensor.new_conns)
        self.ticks += 1
        if os.path.exists(self.panic_file):
            try:
                os.remove(self.panic_file)
            except Exception:
                pass
            self.feed.push(Event("PANIC_PURGE", "warn",
                                 detail="panic flag observed - releasing all rules",
                                 source="engine"))
            self.responder.purge_all("panic-flag")

    def _persist_reputation(self, now):
        """Fold hostile peers into the decayed store and flush it periodically."""
        store = self.reputation
        if store is None:
            return
        for record in self.sensor.peers.values():
            if record.score < self.sensor.scorer.flag_at:
                continue
            # Never remember a peer the trust matrix would refuse to act on.
            # Loopback and the local stack generate plenty of hostile-looking
            # traffic during testing, and a reputation entry for 127.0.0.1 is
            # both meaningless and permanently self-incriminating.
            if not self.trust.actionable(record.ip):
                continue
            store.record(record.ip, record.peak_score or record.score, now)
        if (now - self.last_reputation_flush) >= 30.0:
            self.last_reputation_flush = now
            store.save()

    def _on_transition(self, peer, previous, state, reason, now):
        """
        Alert on lifecycle transitions rather than on score levels.

        This is what stops the feed from flapping: a peer that wobbles across
        the flag threshold emits one event on the way up and nothing more until
        it actually leaves the hot band.
        """
        primary = peer.reasons[0] if peer.reasons else {"code": "ANOMALY", "detail": ""}
        detail = "%.1f %s: %s" % (peer.score, primary["code"], primary["detail"])
        if state == "FLAG":
            self.feed.push(Event("THREAT_FLAGGED", "warn", peer=peer.ip,
                                 detail=detail, source="engine"))
        elif state == "HOSTILE":
            self.feed.push(Event("THREAT_CONFIRMED", "crit", peer=peer.ip,
                                 detail=detail, source="engine"))
            if peer.confirm_ts is None:
                peer.confirm_ts = now
            if self.responder.enabled and (now - peer.last_action) > 30.0:
                reason_text = "%s (%s)" % (primary["code"], primary["detail"])
                if self.responder.quarantine(peer.ip, reason_text, peer.score):
                    peer.last_action = now
                    peer.action_count += 1
        elif state == "COOLING":
            self.feed.push(Event("THREAT_COOLING", "notice", peer=peer.ip,
                                 detail="score decayed below flag - cooling down",
                                 source="engine"))
        elif state == "WATCH" and previous == "COOLING":
            self.feed.push(Event("THREAT_CLEARED", "good", peer=peer.ip,
                                 detail="cooldown elapsed, peer returned to watch",
                                 source="engine"))
        self.log("lifecycle %s %s -> %s (%s) score %.1f"
                 % (peer.ip, previous, state, reason, peer.score), "notice")
        if self.event_log is not None and (state != "WATCH" or previous == "COOLING"):
            self.event_log.record({
                "t": round(now, 3), "kind": "transition", "ip": peer.ip,
                "from": previous, "to": state, "why": reason,
                "score": peer.score, "verdict": peer.verdict,
                "reasons": peer.reasons,
                "reputation": peer.reputation, "fanout": peer.fanout,
                "processes": list(peer.names.keys())[:4],
                "trail": [{"t": t, "from": a, "to": b, "why": c}
                          for t, a, b, c in peer.lifecycle.trail],
            })

    # -- report ----------------------------------------------------------- #
    def report(self):
        guardian = self.guardian.snapshot()
        responder = self.responder.stats()
        return {
            "tool": "deadbolt-sentinel",
            "version": VERSION,
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "host": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "elevated": is_elevated(),
                "ledger_backend": self.reader.backend,
            },
            "uptime_seconds": round(time.time() - self.started_at, 2),
            "ticks": self.ticks,
            "errors": self.errors,
            "sensor": {
                "peers": len(self.sensor.peers),
                "connections_live": self.sensor.total_conns,
                "decoy_ports_requested": self.honeypot.requested,
                "decoy_ports_active": self.honeypot.active_ports,
                "decoy_ports_skipped": self.honeypot.skipped,
                "decoy_hits": self.honeypot.hits,
                "decoy_flood_refused": self.honeypot.flood_events,
                "peers_detail": self.sensor.snapshot_report(),
            },
            "events": {"counters": dict(self.feed.counters),
                       "kinds": dict(self.feed.kinds),
                       "recent": [e.as_dict() for e in self.feed.all()[-60:]]},
            "enforcement": responder,
            "resources": guardian,
            "verdict_counts": self._verdict_counts(),
            "lifecycle_counts": self._lifecycle_counts(),
            "transitions": [{"t": t, "ip": ip, "from": a, "to": b, "why": c}
                            for t, ip, a, b, c in list(self.sensor.transitions)[-40:]],
            "reputation": self.reputation.stats() if self.reputation else None,
            "fanout": self.sensor.fanout.stats(),
            "detection": self._detection_latency(),
        }

    def _lifecycle_counts(self):
        counts = {state: 0 for state in LIFECYCLE_STATES}
        for peer in self.sensor.peers.values():
            state = peer.lifecycle.state
            counts[state] = counts.get(state, 0) + 1
        return counts

    def _detection_latency(self):
        """Evidence-to-verdict latency, measured per peer and reported as best case."""
        info = {"latency_ms": None, "peer": None, "samples": 0}
        best = None
        for peer in self.sensor.peers.values():
            if peer.first_evidence_ts is None or peer.confirm_ts is None:
                continue
            delta = 1000.0 * (peer.confirm_ts - peer.first_evidence_ts)
            if delta < 0:
                continue
            info["samples"] += 1
            if best is None or delta < best[0]:
                best = (delta, peer.ip)
        if best is not None:
            info["latency_ms"] = round(best[0], 1)
            info["peer"] = best[1]
        return info

    def _verdict_counts(self):
        counts = {"OBSERVE": 0, "FLAG": 0, "QUARANTINE": 0}
        for peer in self.sensor.peers.values():
            counts[peer.verdict] = counts.get(peer.verdict, 0) + 1
        return counts

    # -- main loop -------------------------------------------------------- #
    def run(self, duration=None):
        self._install_signals()
        self._enter_cbreak()
        self.responder.recover_stale()
        if self.honeypot.requested:
            active = self.honeypot.start()
            if not active:
                self.feed.push(Event("DECOY_UNAVAILABLE", "warn",
                                     detail="no decoy port could be bound - passive mode only",
                                     source="engine"))
        self.console.begin()
        interval = float(self.config["tick_seconds"])
        deadline = (time.time() + duration) if duration else None
        try:
            while not self._stop.is_set():
                tick_start = time.monotonic()
                try:
                    self.tick()
                    self.errors = 0
                except Exception as exc:
                    self.errors += 1
                    self.log("tick error (%d): %s: %s" % (self.errors, type(exc).__name__, exc), "warn")
                    self.feed.push(Event("SENSOR_ERROR", "warn", detail=str(exc)[:80],
                                         source="engine"))
                    if self.errors >= 10:
                        self.feed.push(Event("FAIL_SAFE_EXIT", "crit",
                                             detail="10 consecutive sensor errors - exiting",
                                             source="engine"))
                        self.exit_code = 4
                        break

                if self.options.json:
                    self._emit_json()
                else:
                    self.console.draw(self.dashboard.frame())

                if self.console.mode != "plain":
                    for key in self._poll_keys():
                        if key in ("q", "Q", "\x1b", "\x03"):
                            self._stop.set()
                        elif key in ("p", "P"):
                            self.responder.purge_all("manual")
                        elif key in ("h", "H"):
                            self.feed.push(Event("HELP", "notice",
                                                 detail="q quit | p purge rules | "
                                                        "DEADBOLT_HOME/panic.flag forces a purge",
                                                 source="engine"))

                elapsed = time.monotonic() - tick_start
                self.guardian.observe(elapsed)
                if self.guardian.tripped:
                    self.exit_code = 3
                    break
                if deadline and time.time() >= deadline:
                    break
                self._stop.wait(max(0.05, interval - elapsed))
        finally:
            self.cleanup()
        return self.exit_code

    def _emit_json(self):
        payload = {
            "t": round(time.time(), 3),
            "tick": self.ticks,
            "conns": self.sensor.total_conns,
            "new": self.sensor.new_conns,
            "peers": len(self.sensor.peers),
            "verdicts": self._verdict_counts(),
            "top": [{"ip": p.ip, "score": p.score, "verdict": p.verdict,
                     "reasons": [r["code"] for r in p.reasons]}
                    for p in self.sensor.top_peers(limit=5)],
            "resources": self.guardian.snapshot(),
            "enforcement": self.responder.stats(),
        }
        sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()


# --------------------------------------------------------------------------- #
#  Self test.  Proves the maths and the plumbing without touching the firewall.
# --------------------------------------------------------------------------- #


def _print_verdict(name, ok, detail=""):
    tag = "\x1b[32mPASS\x1b[0m" if ok else "\x1b[31mFAIL\x1b[0m"
    if not sys.stdout.isatty():
        tag = "PASS" if ok else "FAIL"
    sys.stdout.write("  [%s] %-34s %s\n" % (tag, name, detail))
    return ok


def selftest():
    failures = [0]

    def check(name, ok, detail=""):
        if not _print_verdict(name, ok, detail):
            failures[0] += 1

    # 1. entropy
    uniform = shannon_entropy([1, 1, 1, 1, 1, 1, 1, 1])
    degenerate = shannon_entropy([8, 0, 0, 0])
    check("shannon entropy (uniform=3.0)", abs(uniform - 3.0) < 1e-9, "%.3f" % uniform)
    check("shannon entropy (degenerate=0)", abs(degenerate) < 1e-9, "%.3f" % degenerate)

    # 2. cadence
    steady = coefficient_of_variation([1.0, 1.0, 1.0, 1.0])
    jittery = coefficient_of_variation([0.2, 1.9, 0.4, 2.6, 0.1])
    check("cadence CV (perfect beat=0)", steady < 1e-9, "%.4f" % steady)
    check("cadence CV (human noise>0.5)", jittery > 0.5, "%.4f" % jittery)

    # 3. trust matrix
    trust = TrustMatrix([], allow_private=False, gateway="192.168.1.1",
                        nameservers={"8.8.8.8"}, local_ips={"127.0.0.1", "10.0.0.5"})
    check("trust: loopback protected", trust.why_protected("127.0.0.1") == "loopback")
    check("trust: gateway protected", trust.why_protected("192.168.1.1") == "gateway")
    check("trust: nameserver protected", trust.why_protected("8.8.8.8") == "nameserver")
    check("trust: private lan protected", trust.why_protected("10.9.9.9") == "private-lan")
    check("trust: public routable actionable", trust.actionable("45.146.164.110"))
    check("trust: multicast protected", trust.why_protected("224.0.0.1") == "reserved-space")

    # 4. payload classifier
    cases = {
        b"*\x01\r\nCONFIG SET dir /var/spool\r\n": "redis_pwn",
        b"GET /../../../../etc/passwd HTTP/1.1\r\n": "traversal",
        b'{"method":"mining.subscribe","params":[]}\n': "miner",
        b"SSH-2.0-libssh_0.9.6\r\n": "ssh_probe",
    }
    for payload, expected in cases.items():
        labels = classify_payload(payload)
        check("payload -> %s" % expected, expected in labels, ",".join(labels))
    check("payload: empty is silent", classify_payload(b"") == ["empty"])

    # 5. responder command construction (never executed)
    cfg = merge_config(DEFAULT_CONFIG, {})
    feed = Feed()
    log = lambda message, level="info": None
    for backend, needle in (("netsh", "advfirewall"), ("iptables", "-I")):
        responder = Responder(cfg, feed, trust, log, backend="simulate")
        responder.backend = backend
        tag, argv = responder._build("45.146.164.110")
        check("argv built for %s" % backend, argv and needle in argv and tag.startswith(RULE_TAG_PREFIX),
              " ".join(argv)[:56] + "...")

    # 6. journal round-trip through the stub backend
    stub_cfg = merge_config(DEFAULT_CONFIG, {})
    stub_cfg["enforcement"]["mode"] = "stub"
    stub = Responder(stub_cfg, feed, TrustMatrix([], allow_private=True,
                                                 local_ips={"127.0.0.1"}), log,
                     backend="stub")
    rule = stub.quarantine("203.0.113.9", "selftest", 91.0)
    check("stub applies rule", rule is not None and "203.0.113.9" in stub.stub_table)
    check("journal file written", os.path.isfile(stub.journal_path))
    removed = stub.purge_all("selftest")
    check("purge removes every rule", removed == 1 and not stub.stub_table,
          "%d removed" % removed)
    check("loopback never actionable", stub.quarantine("127.0.0.1", "selftest", 99.0) is None)

    # 7. decoy mesh bind/stop
    probe = Feed()
    trap = Honeypot([49221], probe, bind_ip="127.0.0.1")
    active = trap.start()
    if active:
        try:
            sock = socket.create_connection(("127.0.0.1", 49221), timeout=2.0)
            sock.sendall(b"CONFIG SET dir /tmp\n")
            sock.close()
            time.sleep(0.35)
        except Exception:
            pass
    trap.stop()
    kinds = [e.kind for e in probe.all()]
    check("decoy binds and reports", "DECOY_TOUCH" in kinds, ",".join(sorted(set(kinds))))
    check("decoy classifier fires", "EXPLOIT_REFLEX" in kinds)

    # 8. ledger reader shape
    reader = NetTableReader()
    rows = reader.snapshot(force=True)
    check("kernel ledger readable", isinstance(rows, list),
          "backend=%s rows=%d" % (reader.backend, len(rows)))

    # 9. guardian budget
    guardian = Guardian(cfg, Feed())
    for _ in range(14):
        guardian.sample(99.0, 10 * 1024 * 1024, 0.01)
    check("guardian trips on hot cpu", guardian.tripped, guardian.trip_reason)
    calm = Guardian(cfg, Feed())
    for _ in range(14):
        calm.sample(0.4, 20 * 1024 * 1024, 0.05)
    check("guardian stays quiet when calm", not calm.tripped)
    warm = Guardian(cfg, Feed())
    for _ in range(8):
        warm.sample(60.0, 20 * 1024 * 1024, 0.05)
    check("guardian forgives start-up cost", not warm.tripped, warm.trip_reason)
    check("own rss measurable", own_rss_bytes() > 1024 * 1024,
          fmt_bytes(own_rss_bytes()))
    namer = ProcessNamer()
    check("process attribution works", bool(namer.name(os.getpid())),
          namer.name(os.getpid()))

    # 10. lifecycle state machine: hysteresis, cooldown, no flapping
    machine = Lifecycle(now=1000.0)
    seen_states = []
    for score in (5.0, 5.0):
        change = machine.advance(1001.0, score, 35.0, 70.0, False)
        if change:
            seen_states.append(change[1])
    check("lifecycle reaches WATCH", machine.state == "WATCH", machine.state)
    flapped = 0
    for step in range(12):
        score = 36.0 if step % 2 == 0 else 30.0
        if machine.advance(1002.0 + step, score, 35.0, 70.0, False):
            flapped += 1
    check("lifecycle does not flap across the flag line", flapped <= 2,
          "%d transition(s)" % flapped)
    machine.advance(1100.0, 80.0, 35.0, 70.0, False)
    check("lifecycle escalates to HOSTILE", machine.state == "HOSTILE", machine.state)
    machine.advance(1101.0, 0.0, 35.0, 70.0, False)
    check("lifecycle cools instead of dropping straight to WATCH",
          machine.state == "COOLING", machine.state)
    machine.advance(1102.0, 0.0, 35.0, 70.0, False)
    check("lifecycle holds during cooldown", machine.state == "COOLING", machine.state)
    machine.advance(1101.0 + 60.0, 0.0, 35.0, 70.0, False)
    check("lifecycle returns to WATCH after cooldown", machine.state == "WATCH",
          machine.state)
    machine.advance(1200.0, 90.0, 35.0, 70.0, True)
    check("lifecycle reflects containment", machine.state == "CONTAINED",
          machine.state)
    check("lifecycle trail is bounded", len(machine.trail) <= 16,
          "%d entries" % len(machine.trail))

    # 11. reputation store: persistence, decay, and the conviction cap
    rep_path = os.path.join(state_dir(), "selftest-reputation.json")
    if os.path.isfile(rep_path):
        os.remove(rep_path)
    store = ReputationStore(rep_path, capacity=64, half_life=3600.0)
    store.record("203.0.113.44", 92.0, 10000.0)
    saved = store.save()
    check("reputation persists to disk", saved and os.path.isfile(rep_path))
    reloaded = ReputationStore(rep_path, capacity=64, half_life=3600.0)
    loaded_count = reloaded.load()
    check("reputation reloads", loaded_count == 1, "%d entries" % loaded_count)
    fresh_prior = reloaded.prior("203.0.113.44", 10000.0)
    stale_prior = reloaded.prior("203.0.113.44", 10000.0 + 3600.0)
    check("reputation decays with age", stale_prior < fresh_prior,
          "%.2f -> %.2f" % (fresh_prior, stale_prior))
    check("reputation can never convict alone", fresh_prior <= 30.0,
          "%.2f <= flag threshold 35" % fresh_prior)
    check("unknown peer has no prior", reloaded.prior("198.18.0.1", 10000.0) == 0.0)
    for index in range(200):
        reloaded.record("198.18.%d.%d" % (index // 250, index % 250), 80.0, 10000.0)
    check("reputation store stays bounded", len(reloaded.entries) <= 64,
          "%d entries" % len(reloaded.entries))
    if os.path.isfile(rep_path):
        os.remove(rep_path)

    # 12. fan-out tracker: one process reaching many destinations
    tracker = FanoutTracker(window=30.0, ceiling=14, capacity=32)
    for index in range(20):
        tracker.note(4242, "198.51.100.%d" % index, 5000.0 + index)
    check("fanout counts distinct peers", tracker.spread(4242) == 20,
          "%d peers" % tracker.spread(4242))
    check("fanout trips past the ceiling", 4242 in tracker.sweep(5020.0))
    for index in range(20):
        tracker.note(4242, "198.51.100.%d" % index, 6000.0 + index)
    check("fanout forgets stale peers",
          tracker.spread(4242) == 20 and 4242 not in tracker.sweep(6300.0),
          "%d peers after expiry" % tracker.spread(4242))

    # 13. the weak-signal doctrine still holds after extension
    probe_scorer = Scorer(merge_config(DEFAULT_CONFIG, {}))
    lone = Peer("198.51.100.201")
    lone.reputation = 30.0
    probe_scorer.evaluate(lone, time.time())
    check("a single weak signal stays observable", lone.verdict == "OBSERVE",
          "score %.1f" % lone.score)

    stacked = Peer("198.51.100.202")
    stacked.reputation = 30.0
    stacked.fanout = 40
    base = time.time()
    for index in range(16):
        stacked.note_conn(base, "out", 50000 + index, 1000 + index, "ESTAB")
    stacked.note_conn(base, "out", 51000, 6667, "ESTAB")
    for index in range(8):
        stacked.note_conn(base, "in", 6000 + index, 40000 + index, "ESTAB")
    probe_scorer.evaluate(stacked, base + 0.5)
    weak_codes = [r["code"] for r in stacked.reasons]
    check("every weak signal can fire at once", len(weak_codes) >= 4,
          ",".join(weak_codes))
    check("weak signals cannot reach quarantine",
          stacked.verdict != "QUARANTINE" and stacked.score <= WEAK_CAP,
          "score %.1f, cap %.0f" % (stacked.score, WEAK_CAP))
    strong = Peer("198.51.100.203")
    strong.reputation = 30.0
    strong.note_decoy(6379)
    probe_scorer.evaluate(strong, time.time())
    check("evidence plus a prior can convict", strong.verdict == "QUARANTINE",
          "score %.1f" % strong.score)

    # 14. event log: round-trip, filtering, bounded queue, rotation
    log_path = os.path.join(state_dir(), "selftest-events.jsonl")
    for suffix in ("", ".1", ".2", ".3"):
        if os.path.isfile(log_path + suffix):
            os.remove(log_path + suffix)
    elog = EventLog(log_path)
    for index in range(3):
        elog.submit(Event("TEST_KIND", "warn", peer="198.51.100.9",
                          detail="record %d" % index))
    written = elog.flush()
    back = elog.read(limit=10)
    check("event log round-trips records", written == 3 and len(back) == 3,
          "%d written, %d read" % (written, len(back)))
    check("event log preserves fields",
          bool(back) and back[0].get("ip") == "198.51.100.9"
          and back[0].get("kind") == "TEST_KIND")
    check("event log indexes by address",
          len(elog.read(limit=10, ip="198.51.100.9")) == 3
          and len(elog.read(limit=10, ip="203.0.113.1")) == 0)
    ordering = EventLog(os.path.join(state_dir(), "selftest-order.jsonl"))
    for index in range(5):
        ordering.record({"kind": "SEQ", "n": index})
    ordering.flush()
    newest = ordering.read(limit=2)
    check("event log returns newest first",
          [item.get("n") for item in newest] == [4, 3],
          str([item.get("n") for item in newest]))
    ordering.close()
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write("{this is not json}\n")
    check("event log tolerates a corrupt line", len(elog.read(limit=10)) == 3)
    elog.close()

    bounded = EventLog(os.path.join(state_dir(), "selftest-events2.jsonl"), capacity=4)
    for index in range(10):
        bounded.record({"kind": "NOISE", "n": index})
    suppressed_before = bounded.suppressed
    flushed = bounded.flush()
    check("event log drops rather than grows",
          suppressed_before == 6 and flushed == 5,
          "%d suppressed, %d flushed" % (suppressed_before, flushed))
    bounded.close()

    rotating = EventLog(os.path.join(state_dir(), "selftest-rot.jsonl"),
                        max_bytes=64 * 1024, max_files=2)
    for index in range(1200):
        rotating.submit(Event("BULK", "info", peer="203.0.113.5", detail="x" * 60))
    rotating.flush()
    rotating.close()
    check("event log rotates by size",
          rotating.rotations >= 1 and os.path.isfile(rotating.path + ".1"),
          "%d rotation(s)" % rotating.rotations)

    # 15. the explainer must use the same arithmetic as the live scorer
    mixed = Peer("198.51.100.204")
    mixed.reputation = 30.0
    mixed.fanout = 40
    mixed.note_decoy(6379)
    probe_scorer.evaluate(mixed, time.time())
    rebuilt = reconstruct_score(mixed.reasons)
    check("explain reproduces the live score",
          abs(rebuilt["score"] - mixed.score) < 0.05,
          "%.1f vs %.1f" % (rebuilt["score"], mixed.score))

    explain_path = os.path.join(state_dir(), "selftest-explain.jsonl")
    if os.path.isfile(explain_path):
        os.remove(explain_path)
    seed = EventLog(explain_path)
    seed.record({
        "t": time.time(), "kind": "transition", "ip": "198.51.100.77",
        "from": "WATCH", "to": "HOSTILE", "why": "score>=70", "score": 97.2,
        "verdict": "QUARANTINE",
        "reasons": [
            {"code": "DECOY_TOUCH", "weight": 96.0, "detail": "decoy", "class": "strong"},
            {"code": "PRIOR_OFFENCE", "weight": 30.0, "detail": "prior", "class": "weak"},
        ]})
    seed.flush()
    seed.close()
    plain_cfg = merge_config(DEFAULT_CONFIG, {})
    report = build_explanation("198.51.100.77", plain_cfg, log_path=explain_path,
                               with_live=False, resolve_network=False)
    check("explain finds the evidence", report["log"]["records"] >= 1,
          "%d record(s)" % report["log"]["records"])
    check("explain reconstructs the score",
          bool(report["score"]) and abs(report["score"]["score"] - 97.2) < 0.2,
          "%.1f" % (report["score"]["score"] if report["score"] else -1.0))
    check("explain reports zero drift on a clean log",
          bool(report["score"]) and report["score"]["drift"] == 0.0)
    check("explain attributes the detectors", "DECOY_TOUCH" in report["detectors"])
    loop_report = build_explanation("127.0.0.1", plain_cfg, log_path=explain_path,
                                    with_live=False, resolve_network=False)
    check("explain honours the trust matrix",
          loop_report["trust"]["veto"] == "loopback", str(loop_report["trust"]))
    bad_report = build_explanation("not-an-ip", plain_cfg, log_path=explain_path,
                                   with_live=False, resolve_network=False)
    check("explain rejects a non-address", "error" in bad_report)
    check("explain renders a report", "EXPLAIN" in format_explanation(report))
    for suffix in ("", ".1", ".2", ".3"):
        for base in ("selftest-events.jsonl", "selftest-events2.jsonl",
                     "selftest-rot.jsonl", "selftest-explain.jsonl",
                     "selftest-order.jsonl"):
            target = os.path.join(state_dir(), base + suffix)
            if os.path.isfile(target):
                try:
                    os.remove(target)
                except Exception:
                    pass

    print("")
    if failures[0]:
        print("  %d check(s) failed" % failures[0])
        return 1
    print("  all checks green")
    return 0


# --------------------------------------------------------------------------- #
#  --explain: reconstruct why the engine thinks what it thinks about one address
# --------------------------------------------------------------------------- #


def default_event_log_path():
    return os.path.join(state_dir(), "events.jsonl")


def describe_address(ip):
    try:
        parsed = ip_address(ip)
    except Exception:
        return None
    if parsed.is_loopback:
        return "loopback"
    if parsed.is_multicast:
        return "multicast"
    if parsed.is_link_local:
        return "link-local"
    if parsed.is_unspecified or parsed.is_reserved:
        return "reserved"
    if parsed.is_private:
        return "private (RFC1918/ULA)"
    return "public routable IPv%s" % parsed.version


def build_explanation(ip, config, log_path=None, with_live=True, resolve_network=True):
    """
    Everything the tool knows about one address, assembled from three sources:

      * the truth matrix  -- would it ever act on this address, and why not
      * the reputation store -- decaying memory of earlier sessions
      * the event log     -- what actually happened, when, and on what evidence

    The score is not re-guessed from prose; it is recomputed from the recorded
    detector weights by the same function the live scorer uses, and the result
    is compared against the score that was recorded at the time. A mismatch is
    reported as drift rather than smoothed over.
    """
    now = time.time()
    report = {
        "ip": ip,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "kind": describe_address(ip),
    }
    if report["kind"] is None:
        report["error"] = "not a valid IP address"
        return report

    trust = TrustMatrix(config["allowlist"], config["allow_private_peers"],
                        gateway=default_gateway() if resolve_network else None,
                        nameservers=dns_servers() if resolve_network else None)
    veto = trust.why_protected(ip)
    report["trust"] = {"actionable": veto is None, "veto": veto}

    store = ReputationStore(os.path.join(state_dir(), "reputation.json"),
                            log=lambda message, level="info": None)
    store.load()
    entry = store.entries.get(ip)
    if entry:
        report["reputation"] = {
            "worst": round(entry["worst"], 1),
            "decayed": round(store.decayed(ip, now), 1),
            "prior": store.prior(ip, now),
            "hits": entry["hits"],
            "last_seen": round(now - entry["seen"], 1),
        }
    else:
        report["reputation"] = None

    records = []
    if log_path and os.path.isfile(log_path):
        log = EventLog(log_path, log=lambda message, level="info": None)
        records = log.read(limit=600, ip=ip)
    report["log"] = {
        "path": log_path,
        "exists": bool(log_path and os.path.isfile(log_path)),
        "records": len(records),
    }

    transitions = [r for r in records if r.get("kind") == "transition"]
    transitions.sort(key=lambda r: float(r.get("t", 0)))
    report["transitions"] = [
        {"t": item.get("t"), "from": item.get("from"), "to": item.get("to"),
         "why": item.get("why"), "score": item.get("score")}
        for item in transitions[-10:]
    ]

    detectors = {}
    for item in records:
        if item.get("kind") != "transition":
            continue
        for reason in item.get("reasons", []):
            code = reason.get("code")
            if not code:
                continue
            slot = detectors.setdefault(code, {"count": 0, "weight": 0.0,
                                               "detail": "", "class": reason.get("class", "")})
            slot["count"] += 1
            slot["weight"] = max(slot["weight"], float(reason.get("weight", 0.0)))
            slot["detail"] = reason.get("detail", slot["detail"])
    report["detectors"] = detectors

    scored = [item for item in reversed(transitions) if item.get("reasons")]
    if scored:
        latest = scored[0]
        tally = reconstruct_score(latest["reasons"])
        recorded = latest.get("score")
        report["score"] = tally
        report["score"]["recorded"] = recorded
        report["score"]["verdict"] = latest.get("verdict")
        report["score"]["at"] = latest.get("t")
        report["score"]["drift"] = (None if recorded is None
                                    else round(float(recorded) - tally["score"], 1))
    else:
        report["score"] = None

    if with_live:
        try:
            reader = NetTableReader()
            namer = ProcessNamer()
            rows = [conn for conn in reader.snapshot(force=True)
                    if conn.remote_ip == ip or conn.local_ip == ip]
        except Exception:
            rows = []
        active, listeners = [], []
        for conn in rows:
            entry = {
                "state": conn.state, "local": "%s:%d" % (conn.local_ip, conn.local_port),
                "remote": "%s:%d" % (conn.remote_ip, conn.remote_port),
                "pid": conn.pid, "process": namer.name(conn.pid) if conn.pid else "",
            }
            (listeners if conn.state == "LISTEN" else active).append(entry)
        report["live"] = active[:16]
        report["live_listeners"] = {"count": len(listeners), "sample": listeners[:4]}
    return report


def format_explanation(report, width=74):
    out = []
    rule = "─" * width
    out.append("")
    out.append(" DEADBOLT SENTINEL :: EXPLAIN  %s" % report.get("ip", ""))
    out.append(" " + rule)
    if report.get("error"):
        out.append(" %s" % report["error"])
        out.append("")
        return "\n".join(out)

    out.append(" %-13s %s" % ("IDENTITY", report.get("kind", "unknown")))
    trust = report.get("trust", {})
    if trust.get("actionable"):
        out.append(" %-13s actionable (no structural veto)" % "TRUST")
    else:
        out.append(" %-13s PROTECTED - never acted upon (%s)" % ("TRUST", trust.get("veto")))

    rep = report.get("reputation")
    if rep:
        out.append(" %-13s worst %.1f, decayed %.1f, prior +%.1f, %d sighting(s), last %.0fs ago"
                   % ("REPUTATION", rep["worst"], rep["decayed"], rep["prior"],
                      rep["hits"], rep["last_seen"]))
    else:
        out.append(" %-13s none - first time this engine has seen this address" % "REPUTATION")

    log = report.get("log", {})
    if not log.get("exists"):
        out.append(" %-13s no log at %s" % ("EVIDENCE", log.get("path")))
    else:
        out.append(" %-13s %d record(s) for this address in %s"
                   % ("EVIDENCE", log.get("records", 0), log.get("path")))

    detectors = report.get("detectors") or {}
    if detectors:
        out.append("")
        out.append(" DETECTORS FIRED")
        for code in sorted(detectors, key=lambda c: -detectors[c]["weight"]):
            slot = detectors[code]
            out.append("   %-20s %5.1f  x%-3d %-6s %s"
                       % (code, slot["weight"], slot["count"],
                          slot["class"][:6], slot["detail"][:38]))

    score = report.get("score")
    if score:
        out.append("")
        out.append(" SCORE RECONSTRUCTION")
        out.append("   weak   %5.1f %s  %s"
                   % (score["weak_component"],
                      "(capped)" if score["weak_capped"] else "        ",
                      ",".join(score["weak_codes"]) or "-"))
        out.append("   strong %5.1f           %s"
                   % (score.get("strong_component", 0.0),
                      ",".join(score["strong_codes"]) or "-"))
        out.append("   result %5.1f   verdict %s" %
                   (score["score"], score.get("verdict") or "-"))
        drift = score.get("drift")
        recorded_at = float(score.get("at") or 0)
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(recorded_at)) \
            if recorded_at else "unknown time"
        if drift is None:
            out.append("   logged score unavailable for comparison")
        elif abs(drift) < 0.15:
            out.append("   = %.1f recorded at %s (no drift)" % (float(score.get("recorded") or 0), when))
        else:
            out.append("   DRIFT %+0.1f vs %.1f recorded at %s - detector weights changed since"
                       % (drift, float(score.get("recorded") or 0), when))
    else:
        out.append("")
        out.append(" SCORE RECONSTRUCTION")
        out.append("   no scored decision recorded for this address")

    transitions = report.get("transitions") or []
    if transitions:
        out.append("")
        out.append(" LIFECYCLE")
        for item in transitions[-6:]:
            stamp = time.strftime("%H:%M:%S", time.localtime(float(item.get("t") or 0)))
            out.append("   %s  %-9s -> %-9s  %5.1f  %s"
                       % (stamp, item.get("from"), item.get("to"),
                          float(item.get("score") or 0), item.get("why")))

    live = report.get("live")
    listeners = report.get("live_listeners") or {}
    if live:
        out.append("")
        out.append(" LIVE CONNECTIONS")
        for conn in live[:10]:
            who = conn["process"] or "-"
            out.append("   %-10s %-22s -> %-22s %s"
                       % (conn["state"], conn["local"], conn["remote"], who[:18]))
    elif live is not None:
        out.append("")
        out.append(" LIVE CONNECTIONS")
        out.append("   no active connection right now")
    if listeners.get("count"):
        out.append("   %d listening socket(s) on this address%s"
                   % (listeners["count"],
                      "" if not live else " (hidden here to keep the view useful)"))

    out.append(" " + rule)
    out.append("")
    return "\n".join(out)


def show_history(count, log_path):
    if not log_path or not os.path.isfile(log_path):
        return "no event log at %s\nrun with --event-log to start recording" % log_path
    log = EventLog(log_path, log=lambda message, level="info": None)
    records = log.read(limit=count)
    if not records:
        return "event log at %s is empty" % log_path
    lines = []
    for item in reversed(records):
        stamp = time.strftime("%H:%M:%S", time.localtime(float(item.get("t") or 0)))
        kind = str(item.get("kind", "?"))[:18]
        peer = str(item.get("ip", ""))[:16]
        detail = str(item.get("why") or item.get("detail") or "")
        if item.get("kind") == "transition":
            detail = "%s -> %s  %s" % (item.get("from"), item.get("to"), detail)
        lines.append("%s  %-18s %-16s %s" % (stamp, kind, peer, detail[:44]))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #


def build_parser():
    parser = argparse.ArgumentParser(
        prog="deadbolt",
        description="DEADBOLT SENTINEL - zero-dependency host intrusion detection "
                    "and containment.",
        epilog="Observe by default. Enforcement requires --enforce and elevation.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="deadbolt-sentinel %s" % VERSION)
    parser.add_argument("--once", action="store_true",
                        help="single scan, print report, exit")
    parser.add_argument("--duration", type=float, default=None,
                        help="run for N seconds then report and exit")
    parser.add_argument("--json", action="store_true", help="emit JSONL telemetry per tick")
    parser.add_argument("--report", default=None, help="write a JSON report to this path")
    parser.add_argument("--no-decoy", action="store_true", help="disable the decoy mesh")
    parser.add_argument("--decoy-ports", default=None,
                        help="comma separated decoy ports (default: %s)"
                             % ",".join(str(p) for p in DEFAULT_DECOY_PORTS))
    parser.add_argument("--backend", default=None,
                        choices=["observe", "simulate", "stub", "netsh", "iptables", "pfctl"],
                        help="enforcement backend")
    parser.add_argument("--enforce", action="store_true",
                        help="arm the platform firewall backend (needs admin/root)")
    parser.add_argument("--dry-run", action="store_true",
                        help="build and journal enforcement commands without executing")
    parser.add_argument("--allow", action="append", default=[],
                        help="address that may never be acted upon (repeatable)")
    parser.add_argument("--allow-private", action="store_true",
                        help="permit enforcement against RFC1918 peers")
    parser.add_argument("--config", default=None, help="JSON config file")
    parser.add_argument("--log", default=None, help="append operational log to this file")
    parser.add_argument("--verbose", action="store_true", help="log to stderr")
    parser.add_argument("--tty-mode", default=None, choices=["vt", "win32", "plain"],
                        help="force a terminal backend")
    parser.add_argument("--selftest", action="store_true", help="run internal checks and exit")
    parser.add_argument("--event-log", nargs="?", const="", default=None, metavar="PATH",
                        help="record a JSONL event log (default location if PATH omitted)")
    parser.add_argument("--event-log-max-mb", type=float, default=None, metavar="MB",
                        help="rotate the event log at this size (default 8)")
    parser.add_argument("--history", type=int, default=None, metavar="N",
                        help="print the last N records from the event log and exit")
    parser.add_argument("--explain", default=None, metavar="IP",
                        help="forensic report for one address and exit")
    parser.add_argument("--print-config", action="store_true", help="dump effective config")
    parser.add_argument("--purge", action="store_true",
                        help="release every rule this tool has ever applied, then exit")
    return parser


def resolve_backend(options):
    if options.dry_run:
        return "simulate"
    if options.backend:
        return options.backend
    if options.enforce:
        if IS_WINDOWS:
            return "netsh"
        if IS_LINUX:
            return "iptables"
        if IS_DARWIN:
            return "pfctl"
        return "simulate"
    return "observe"


def main(argv=None):
    configure_stdio()
    parser = build_parser()
    options = parser.parse_args(argv)

    if options.selftest:
        return selftest()

    config = merge_config(DEFAULT_CONFIG, {})
    if options.config:
        try:
            with open(options.config, "r") as handle:
                config = merge_config(DEFAULT_CONFIG, json.load(handle))
        except Exception as exc:
            sys.stderr.write("config error: %s\n" % exc)
            return 2
    if options.decoy_ports:
        try:
            ports = [int(p.strip()) for p in options.decoy_ports.split(",") if p.strip()]
            config["decoy_ports"] = [p for p in ports if 1 <= p <= 65535]
        except Exception:
            sys.stderr.write("bad --decoy-ports\n")
            return 2
    config["allow_private_peers"] = bool(options.allow_private)
    config["allowlist"] = sorted(set(config["allowlist"]) | set(options.allow))
    options.backend = resolve_backend(options)

    if options.event_log is not None:
        config["event_log"] = options.event_log or default_event_log_path()
    if options.event_log_max_mb:
        config["event_log_max_mb"] = max(1.0, float(options.event_log_max_mb))
    event_log_path = config.get("event_log") or default_event_log_path()

    if options.explain is not None:
        report = build_explanation(options.explain, config, log_path=event_log_path)
        sys.stdout.write(format_explanation(report))
        return 0 if not report.get("error") else 2

    if options.history is not None:
        sys.stdout.write(show_history(max(1, options.history), event_log_path) + "\n")
        return 0

    if options.print_config:
        print(json.dumps({"config": config, "backend": options.backend}, indent=2))
        return 0

    if options.purge:
        feed = Feed()
        trust = TrustMatrix([], allow_private=True)
        responder = Responder(config, feed, trust,
                              lambda m, l="info": sys.stdout.write(m + "\n"),
                              backend=options.backend or "simulate")
        removed = responder.recover_stale()
        print("released %d rule(s) recorded in %s" % (removed, responder.journal_path))
        return 0

    engine = Engine(config, options)

    if options.once:
        engine.responder.recover_stale()
        if engine.honeypot.requested:
            engine.honeypot.start()
            time.sleep(0.6)                      # let the mesh settle before scanning
        cpu_before = time.process_time()
        wall_before = time.monotonic()
        engine.tick()
        engine.tick()
        span = max(1e-6, time.monotonic() - wall_before)
        engine.guardian.sample(100.0 * (time.process_time() - cpu_before) / span,
                               own_rss_bytes(), span)
        payload = engine.report()
        if options.report:
            with open(options.report, "w") as handle:
                json.dump(payload, handle, indent=2)
        if options.json:
            print(json.dumps(payload))
        else:
            _print_report(payload)
        engine.cleanup()
        return 0

    code = engine.run(duration=options.duration)

    payload = engine.report()
    if options.report:
        try:
            with open(options.report, "w") as handle:
                json.dump(payload, handle, indent=2)
            engine.log("report written to %s" % options.report, "info")
        except Exception as exc:
            engine.log("report write failed: %s" % exc, "warn")
    if not options.json:
        _print_report(payload)
    return code


def _print_report(payload):
    sensor = payload["sensor"]
    resources = payload["resources"]
    enforcement = payload["enforcement"]
    print("")
    print("  DEADBOLT SENTINEL %s  uptime %ss  ticks %d" % (
        payload["version"], payload["uptime_seconds"], payload["ticks"]))
    print("  ledger=%s  peers=%d  live_conns=%d  decoys=%s" % (
        payload["host"]["ledger_backend"], sensor["peers"], sensor["connections_live"],
        ",".join(str(p) for p in sensor["decoy_ports_active"]) or "none"))
    if resources.get("cpu_reliable"):
        cpu_text = "%.2f%%" % resources["cpu_pct"]
    else:
        # A single scan measures CPU across interpreter start-up, which says
        # nothing about steady-state cost. Say so instead of printing a lie.
        cpu_text = "n/a (start-up window)"
    print("  cpu=%s  rss=%.1fMB  enforcement=%s armed=%s rules=%d" % (
        cpu_text, resources["rss_mb"], enforcement["backend"],
        enforcement["armed"], enforcement["active_rules"]))
    detail = sensor["peers_detail"]
    if detail:
        print("  top peers:")
        for peer in detail[:8]:
            codes = ",".join(r["code"] for r in peer["reasons"][:3])
            print("    %-16s %5.1f  %-11s %s" % (peer["ip"], peer["score"],
                                                 peer["verdict"], codes))
    else:
        print("  no threats scored this window")
    print("")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)




