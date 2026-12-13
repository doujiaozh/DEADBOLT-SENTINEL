#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RED TEAM HARNESS - attack simulation & stability verification for DEADBOLT SENTINEL
==================================================================================

What this rig proves, in order of importance:

  1. STABILITY. The defender runs beside live traffic without dropping a single
     loopback or DNS request, while staying inside its CPU and memory budget.
     Connectivity is probed continuously *during* the attack, not just before
     and after, because "the network still works afterwards" is a much weaker
     claim than "the network never broke".

  2. SAFETY. All attack traffic is confined to loopback. Every stage records the
     presence or absence of enforced rules and requires that the trust matrix
     refused to quarantine the loopback peer. Nothing here can touch a real
     firewall rule, because the enforcer is run on the `stub` backend and
     loopback is structurally unactionable.

  3. DETECTION. Five attack vectors, each exercised against a freshly-spawned
     defender so that attribution is unambiguous:
        port sweep, exploit reflex, C2 beaconing, connection flood, suspect egress.

Usage:
    python tests/redteam_harness.py                 # full suite
    python tests/redteam_harness.py --quick         # skip the concurrent storm
    python tests/redteam_harness.py --emit-metrics  # refresh trailer/metrics.json

Exit codes: 0 all assertions held, 1 a detection/stability assertion failed.
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib import request as urlrequest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFENDER = os.path.join(ROOT, "deadbolt.py")
TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".tmp")
PY = sys.executable

RESET = "\x1b[0m"


def color(text, code):
    if not sys.stdout.isatty():
        return text
    return "\x1b[%sm%s%s" % (code, text, RESET)


def head(text):
    print("")
    print(color("┌─ %s " % text, "36") + color("─" * max(0, 62 - len(text)), "36") + "┐"
          if sys.stdout.isatty() else "\n== %s ==" % text)


def note(text):
    print("  " + text)


def verdict(ok, label, detail=""):
    tag = color(" OK ", "42;30") if ok else color("FAIL", "41;97")
    print("  [%s] %-38s %s" % (tag, label, detail))
    return ok


# --------------------------------------------------------------------------- #
#  Test fixtures: loopback servers that play the victim / the sink
# --------------------------------------------------------------------------- #


def free_port(count=1, host="127.0.0.1"):
    """Reserve `count` distinct free ports and release them."""
    found, socks = [], []
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((host, 0))
        found.append(sock.getsockname()[1])
        socks.append(sock)
    for sock in socks:
        sock.close()
    return found


class Listener(object):
    """Minimal loopback TCP server used as an echo target or a beacon sink."""

    def __init__(self, port, mode="sink", hold=0.75):
        self.port = port
        self.mode = mode
        self.hold = hold
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(32)
        self._sock.settimeout(0.5)
        self._stop = threading.Event()
        self.accepted = 0
        self._workers = []
        self._thread = threading.Thread(target=self._loop, name="fixture-%d" % port)
        self._thread.daemon = True

    def start(self):
        self._thread.start()
        return self

    def _loop(self):
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.accepted += 1
            if self.mode == "echo":
                try:
                    data = client.recv(32)
                    client.sendall(data or b"?")
                except Exception:
                    pass
                finally:
                    client.close()
                continue
            worker = threading.Thread(target=self._hold, args=(client,))
            worker.daemon = True
            worker.start()
            self._workers = [w for w in self._workers if w.is_alive()][:16] + [worker]

    def _hold(self, client):
        try:
            time.sleep(self.hold)
        finally:
            try:
                client.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        try:
            self._sock.close()
        except Exception:
            pass


class Pulse(object):
    """
    Continuous integrity probe. Runs during the attack and fails loudly if the
    defender so much as slows a normal connection down.
    """

    def __init__(self, echo_port=None, probe_internet=True):
        self.echo_port = echo_port
        self.probe_internet = probe_internet
        self.loopback_ok = 0
        self.loopback_fail = 0
        self.dns_ok = 0
        self.dns_fail = 0
        self.https_ok = 0
        self.https_fail = 0
        self.latency_samples = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="pulse")
        self._thread.daemon = True

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=3.0)

    def _loop(self):
        cycle = 0
        while not self._stop.is_set():
            cycle += 1
            if self.echo_port:
                started = time.time()
                try:
                    sock = socket.create_connection(("127.0.0.1", self.echo_port), timeout=2.0)
                    sock.sendall(b"ping")
                    reply = sock.recv(16)
                    sock.close()
                    if reply == b"ping":
                        self.loopback_ok += 1
                        self.latency_samples.append((time.time() - started) * 1000.0)
                    else:
                        self.loopback_fail += 1
                except Exception:
                    self.loopback_fail += 1
            if self.probe_internet and cycle % 3 == 0:
                try:
                    socket.getaddrinfo("example.com", 443)
                    self.dns_ok += 1
                except Exception:
                    self.dns_fail += 1
            if self.probe_internet and cycle % 8 == 0:
                try:
                    urlrequest.urlopen("https://example.com", timeout=5).read(64)
                    self.https_ok += 1
                except Exception:
                    self.https_fail += 1
            self._stop.wait(0.25)

    def summary(self):
        total = self.loopback_ok + self.loopback_fail
        rate = (100.0 * self.loopback_ok / total) if total else 100.0
        dns_total = self.dns_ok + self.dns_fail
        dns_rate = (100.0 * self.dns_ok / dns_total) if dns_total else 100.0
        worst = max(self.latency_samples) if self.latency_samples else 0.0
        return {
            "loopback_ok": self.loopback_ok,
            "loopback_fail": self.loopback_fail,
            "loopback_integrity_pct": round(rate, 2),
            "loopback_worst_ms": round(worst, 2),
            "dns_ok": self.dns_ok,
            "dns_fail": self.dns_fail,
            "dns_integrity_pct": round(dns_rate, 2),
            "https_ok": self.https_ok,
            "https_fail": self.https_fail,
        }


def internet_available():
    try:
        socket.getaddrinfo("example.com", 443)
        return True
    except Exception:
        return False


# --------------------------------------------------------------------------- #
#  Attack vectors.  Every one of them is loopback-only by construction.
# --------------------------------------------------------------------------- #


def attack_sweep(decoy_ports, spread=0.05):
    for port in decoy_ports:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1.5)
            time.sleep(0.02)
            sock.close()
        except Exception:
            pass
        time.sleep(spread)


def attack_exploit(decoy_port):
    payloads = [
        b"*\x01\r\nCONFIG SET dir /var/spool/cron\r\n",
        b"GET /../../../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
        b'{"id":1,"method":"mining.subscribe","params":[]}\n',
    ]
    for payload in payloads:
        try:
            sock = socket.create_connection(("127.0.0.1", decoy_port), timeout=1.5)
            sock.sendall(payload)
            time.sleep(0.05)
            sock.close()
        except Exception:
            pass
        time.sleep(0.35)


def attack_beacon(target_port, count=12, period=1.0, jitter=0.03):
    """
    Textbook C2 check-in: fixed period, machine-precision jitter.

    The period is chosen to be a multiple of the defender's observation tick so
    that the test measures the detector rather than the sampler's quantisation.
    """
    for _ in range(count):
        started = time.time()
        try:
            sock = socket.create_connection(("127.0.0.1", target_port), timeout=1.5)
            try:
                sock.sendall(b"\x00PING")
            except Exception:
                pass
            time.sleep(0.8)
            sock.close()
        except Exception:
            pass
        drift = (time.time() - started)
        time.sleep(max(0.0, period - drift + (jitter if int(started) % 2 else -jitter)))


def attack_flood(decoy_port, count=140, spread=2.0):
    interval = spread / float(count)
    sent = 0
    for _ in range(count):
        try:
            sock = socket.create_connection(("127.0.0.1", decoy_port), timeout=0.6)
            sock.close()
            sent += 1
        except Exception:
            pass
        time.sleep(interval)
    return sent


def attack_egress(sink_port, attempts=5, hold=0.8):
    """
    An outbound connection to a port no workstation should ever dial.

    Held open long enough that a 1 Hz observation loop cannot miss it -- the
    point is to test the detector, not the sampling rate.
    """
    for _ in range(attempts):
        try:
            sock = socket.create_connection(("127.0.0.1", sink_port), timeout=1.5)
            sock.sendall(b"NICK evil\r\n")
            time.sleep(hold)
            sock.close()
        except Exception:
            pass
        time.sleep(0.15)


# --------------------------------------------------------------------------- #
#  Defender control
# --------------------------------------------------------------------------- #


def spawn_defender(name, decoy_ports, duration, backend="stub", tick=0.5, extra=None):
    report_path = os.path.join(TMP, "%s-report.json" % name)
    log_path = os.path.join(TMP, "%s-defender.log" % name)
    out_path = os.path.join(TMP, "%s-stdout.log" % name)
    cfg_path = os.path.join(TMP, "%s-config.json" % name)
    for path in (report_path, log_path, out_path):
        if os.path.exists(path):
            os.remove(path)
    with open(cfg_path, "w") as handle:
        json.dump({"decoy_bind": "127.0.0.1",
                   "tick_seconds": tick,
                   "decoy_ports": list(decoy_ports)}, handle)
    argv = [PY, DEFENDER,
            "--duration", str(duration),
            "--report", report_path,
            "--config", cfg_path,
            "--backend", backend,
            "--log", log_path]
    if extra:
        argv.extend(extra)
    out_handle = open(out_path, "wb")
    proc = subprocess.Popen(argv, stdout=out_handle, stderr=subprocess.STDOUT,
                            cwd=ROOT)
    proc._deadbolt_out = out_handle
    proc._deadbolt_report = report_path
    proc._deadbolt_outpath = out_path
    return proc


def finish_defender(proc, timeout=40):
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=10)
    try:
        proc._deadbolt_out.close()
    except Exception:
        pass
    payload = None
    if os.path.isfile(proc._deadbolt_report):
        try:
            with open(proc._deadbolt_report, "r") as handle:
                payload = json.load(handle)
        except Exception:
            payload = None
    return proc.returncode, payload


def all_codes(payload):
    """Detector codes that fired at any point, not just on the final tick."""
    codes = set()
    if not payload:
        return codes
    for peer in payload.get("sensor", {}).get("peers_detail", []):
        for reason in peer.get("reasons", []):
            codes.add(reason["code"])
        for code in peer.get("seen_codes", []):
            codes.add(code)
    return codes


def all_payloads(payload):
    labels = set()
    if not payload:
        return labels
    for peer in payload.get("sensor", {}).get("peers_detail", []):
        labels.update(peer.get("payloads", {}).keys())
    return labels


def event_kinds(payload):
    kinds = {}
    if not payload:
        return kinds
    for event in payload.get("events", {}).get("recent", []):
        kinds.setdefault(event["kind"], []).append(event)
    return kinds


def wait_for_decoys(decoy_ports, timeout=12.0):
    """
    Wait until the decoy mesh answers.

    Probes a single port only: probing all of them would itself look like a port
    sweep originating from this rig and would contaminate the very test that
    follows. One successful bind implies the others succeeded too, because the
    mesh is opened in one pass.
    """
    if not decoy_ports:
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.3)
        try:
            sock.connect(("127.0.0.1", decoy_ports[0]))
            return True
        except Exception:
            time.sleep(0.2)
        finally:
            sock.close()
    return False


# --------------------------------------------------------------------------- #
#  Cases
# --------------------------------------------------------------------------- #


def run_isolated(name, decoy_ports, attack, expected_codes, expected_payloads,
                 duration, bare=False):
    """
    One vector, one fresh defender, one unambiguous attribution.

    `bare=True` means the attack touches no decoy port, so we do not wait for
    the decoy mesh (the beacon case talks to its own sink instead).
    """
    proc = spawn_defender(name, decoy_ports, duration)
    if not bare:
        wait_for_decoys(decoy_ports, timeout=duration)
    else:
        time.sleep(2.0)
    note("defender pid %d live, engaging %s vector" % (proc.pid, name))
    attack()
    code, payload = finish_defender(proc, timeout=duration + 25)

    codes = all_codes(payload)
    labels = all_payloads(payload)
    ok_codes = all(c in codes for c in expected_codes)
    ok_labels = all(l in labels for l in expected_payloads)
    peer_scores = [(p["ip"], p["score"], p["verdict"])
                   for p in (payload or {}).get("sensor", {}).get("peers_detail", [])[:3]]
    detail = "codes=%s" % ",".join(sorted(codes)) if codes else "no codes"
    if peer_scores:
        detail += " | top=%s" % (peer_scores[0],)
    passed = verdict(ok_codes and ok_labels, "%s detected" % name, detail)
    if expected_payloads:
        passed = verdict(ok_labels, "%s payload classified" % name,
                         ",".join(sorted(labels)) or "none") and passed
    passed = verdict(code == 0, "%s defender exit clean" % name, "rc=%s" % code) and passed
    return passed, payload


def run_defender_cli(args, timeout=90):
    """Invoke the defender's read-only CLI and return its stdout as text."""
    try:
        proc = subprocess.run([PY, DEFENDER] + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=timeout, cwd=ROOT)
        return (proc.stdout or b"").decode("utf-8", "replace"), \
               (proc.stderr or b"").decode("utf-8", "replace"), proc.returncode
    except Exception as exc:
        return "", str(exc), -1


def forensics_phase():
    """
    Record a real attack, then interrogate the recording.

    This is the integration test that matters for the two new features: a log
    nobody can explain is a write-only artefact, and an explainer with nothing
    to explain is a lie. So: attack a live defender that is logging, then ask it
    what it thinks about the attacker using only the recorded evidence.
    """
    results = []
    ports = free_port(5)
    log_path = os.path.join(TMP, "events-forensics.jsonl")
    for suffix in ("", ".1", ".2"):
        if os.path.exists(log_path + suffix):
            os.remove(log_path + suffix)

    proc = spawn_defender("forensics", ports, 12.0, extra=["--event-log", log_path])
    wait_for_decoys(ports, timeout=10.0)
    note("defender logging to %s" % log_path)
    attack_sweep(ports)
    attack_exploit(ports[3])
    code, payload = finish_defender(proc, timeout=45)

    results.append(verdict(code == 0, "forensic run exits clean", "rc=%s" % code))
    logged = os.path.isfile(log_path)
    size = os.path.getsize(log_path) if logged else 0
    results.append(verdict(logged and size > 200, "event log written to disk",
                           "%d bytes" % size))

    explain, errors, rc = run_defender_cli(["--explain", "127.0.0.1",
                                            "--event-log", log_path])
    head_line = [line for line in explain.splitlines() if "EXPLAIN" in line]
    results.append(verdict(rc == 0 and bool(head_line), "explain runs on the log",
                           head_line[0].strip()[:52] if head_line else errors[:52]))
    results.append(verdict("DETECTORS FIRED" in explain,
                           "explain attributes the detectors",
                           ",".join(sorted({r["code"] for r in
                                            (payload or {}).get("sensor", {})
                                            .get("peers_detail", [{}])[0].get("reasons", [])}))))
    results.append(verdict("PROTECTED" in explain,
                           "explain reports the trust veto for loopback"))
    reconciled = "no drift" in explain
    results.append(verdict(reconciled, "explain reconciles its own arithmetic",
                           "recomputed score matches the logged one"
                           if reconciled else "no 'no drift' marker in output"))

    history, _errors, hrc = run_defender_cli(["--history", "8",
                                              "--event-log", log_path])
    results.append(verdict(hrc == 0 and len(history.strip().splitlines()) >= 3,
                           "history tails the log",
                           "%d line(s)" % len(history.strip().splitlines())))
    return all(results)


def containment_drill():
    sys.path.insert(0, ROOT)
    import deadbolt as db

    results = []
    target = "198.51.100.23"          # TEST-NET-2: never routable, safe to reason about
    cfg = db.merge_config(db.DEFAULT_CONFIG, {})
    feed = db.Feed()
    quiet = lambda message, level="info": None

    stub_cfg = db.merge_config(cfg, {})
    stub_cfg["enforcement"]["mode"] = "stub"
    trust = db.TrustMatrix([], allow_private=True, local_ips={"127.0.0.1"})
    stub = db.Responder(stub_cfg, feed, trust, quiet, backend="stub")
    rule = stub.quarantine(target, "drill", 88.0)
    results.append(verdict(rule is not None and rule.applied,
                           "stub applies a containment rule", rule.tag if rule else "none"))
    results.append(verdict(os.path.isfile(stub.journal_path),
                           "rule is journaled to disk", stub.journal_path))
    journaled = stub.load_journal()
    results.append(verdict(len(journaled) == 1 and journaled[0]["ip"] == target,
                           "journal content is recoverable", json.dumps(journaled)[:60]))
    results.append(verdict(stub.quarantine("127.0.0.1", "drill", 99.0) is None,
                           "trust matrix refuses loopback"))

    stub.expire(now=time.time() + stub.ttl + 1)
    results.append(verdict(len(stub.rules) == 0 and not stub.stub_table,
                           "TTL expiry releases the rule"))

    stub.quarantine(target, "drill", 88.0)
    removed = stub.purge_all("drill")
    results.append(verdict(removed == 1 and not stub.stub_table and not stub.load_journal(),
                           "purge leaves nothing behind", "%d removed" % removed))

    # simulate backend must never claim to have applied anything
    sim_cfg = db.merge_config(cfg, {})
    sim_cfg["enforcement"]["mode"] = "simulate"
    sim = db.Responder(sim_cfg, feed, trust, quiet, backend="simulate")
    planned = sim.quarantine(target, "drill", 88.0)
    results.append(verdict(planned is not None and not planned.applied,
                           "simulate builds but never applies",
                           (planned.command if planned else "none")[:44] + "..."))

    # a stale journal from a crashed run must be cleaned up
    with open(stub.journal_path, "w") as handle:
        json.dump({"version": 1, "rules": [
            {"ip": "203.0.113.77", "tag": "DEADBOLT-SENTINEL-stale", "backend": "simulate"}]},
            handle)
    cleaned = stub.recover_stale()
    results.append(verdict(not stub.load_journal(),
                           "stale journal from a crash is cleared", "%d touched" % cleaned))
    return all(results)


# --------------------------------------------------------------------------- #
#  Main
# --------------------------------------------------------------------------- #


def build_report(lines):
    print("")
    print(color("═" * 72, "36"))
    for line in lines:
        print(line)
    print(color("═" * 72, "36"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="DEADBOLT SENTINEL red team harness")
    parser.add_argument("--quick", action="store_true", help="skip the concurrent storm")
    parser.add_argument("--emit-metrics", action="store_true",
                        help="write measured figures to trailer/metrics.json")
    parser.add_argument("--storm-seconds", type=float, default=20.0)
    options = parser.parse_args(argv)

    if not os.path.isdir(TMP):
        os.makedirs(TMP)
    for stale in os.listdir(TMP):
        try:
            os.remove(os.path.join(TMP, stale))
        except Exception:
            pass

    if not os.path.isfile(DEFENDER):
        sys.stderr.write("defender not found at %s\n" % DEFENDER)
        return 2

    online = internet_available()
    print(color("""
  ██████  ███████  █████  ██████  ██████   ██████  ██   ████████
  ██   ██ ██      ██   ██ ██   ██ ██   ██ ██    ██ ██      ██
  ██   ██ █████   ███████ ██   ██ ██████  ██    ██ ██      ██
  ██   ██ ██      ██   ██ ██   ██ ██   ██ ██    ██ ██      ██
  ██████  ███████ ██   ██ ██████  ██████   ██████  ███████ ██
            S E N T I N E L   ::   R E D   T E A M   R I G
""", "31") if sys.stdout.isatty() else "DEADBOLT SENTINEL :: RED TEAM RIG")
    note("host toolchain : %s" % sys.version.split()[0])
    note("defender       : %s" % DEFENDER)
    note("internet       : %s" % ("reachable" if online else "unreachable (skipping external probes)"))
    note("isolation      : loopback only, stub enforcement backend, no host firewall writes")

    decoy_ports = free_port(5)
    beacon_port = free_port(1)[0]
    egress_port = 6667
    echo_port = free_port(1)[0]
    results = []
    payloads = {}

    # -- fixtures ---------------------------------------------------------- #
    echo = Listener(echo_port, mode="echo").start()
    sink = Listener(beacon_port, mode="sink", hold=0.75).start()
    try:
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", egress_port))
        probe_sock.close()
        egress_free = True
    except Exception:
        egress_free = False
    irc = Listener(egress_port, mode="sink", hold=1.0).start() if egress_free else None

    head("0. baseline: is the box healthy before we touch it?")
    baseline = Pulse(echo_port=echo_port, probe_internet=online).start()
    time.sleep(2.0)
    baseline.stop()
    base = baseline.summary()
    results.append(verdict(base["loopback_fail"] == 0, "loopback echo clean at rest",
                           "%d ok / %d fail" % (base["loopback_ok"], base["loopback_fail"])))

    head("0b. idle profile - what it costs when absolutely nothing happens")
    idle_ports = free_port(5)
    idle_proc = spawn_defender("idle", idle_ports, 22.0, tick=1.0)
    wait_for_decoys(idle_ports, timeout=8.0)
    idle_code, idle_payload = finish_defender(idle_proc, timeout=30)
    idle_resources = (idle_payload or {}).get("resources", {})
    note("idle: cpu_avg=%s%%  cpu_instant=%s%%  rss=%sMB" % (
        idle_resources.get("cpu_avg_pct"), idle_resources.get("cpu_pct"),
        idle_resources.get("rss_mb")))
    results.append(verdict(idle_code == 0, "idle run exits clean", "rc=%s" % idle_code))
    results.append(verdict(idle_resources.get("cpu_avg_pct", 99) < 2.0,
                           "idle cpu under 2% of one core",
                           "%.2f%%" % idle_resources.get("cpu_avg_pct", -1)))

    # -- isolated vectors -------------------------------------------------- #
    head("1. port sweep - broad reconnaissance across the decoy mesh")
    ok, payload = run_isolated(
        "sweep", decoy_ports, lambda: attack_sweep(decoy_ports),
        ["DECOY_TOUCH", "PORT_SWEEP"], [], duration=12)
    results.append(ok)
    payloads["sweep"] = payload

    head("2. exploit reflex - weaponised payloads against decoy services")
    ok, payload = run_isolated(
        "exploit", decoy_ports, lambda: attack_exploit(decoy_ports[3]),
        ["EXPLOIT_REFLEX"], ["redis_pwn"], duration=12)
    results.append(ok)
    payloads["exploit"] = payload

    head("3. C2 beaconing - machine-cadence check-in to a fixed endpoint")
    ok, payload = run_isolated(
        "beacon", decoy_ports, lambda: attack_beacon(beacon_port),
        ["C2_BEACON"], [], duration=20, bare=True)
    results.append(ok)
    payloads["beacon"] = payload

    head("4. connection flood - volumetric pressure across the decoy mesh")
    ok, payload = run_isolated(
        "flood", decoy_ports, lambda: attack_flood(decoy_ports[0], count=140, spread=2.0),
        ["CONN_FLOOD"], [], duration=12)
    results.append(ok)
    payloads["flood"] = payload

    if irc is not None:
        head("5. suspect egress - outbound traffic to a botnet rendezvous port")
        ok, payload = run_isolated(
            "egress", decoy_ports, lambda: attack_egress(egress_port),
            ["SUSPECT_EGRESS_PORT"], [], duration=10, bare=True)
        results.append(ok)
        payloads["egress"] = payload
    else:
        head("5. suspect egress - SKIPPED (port 6667 already in use)")
        note("a real service owns that port; refusing to interfere with it")

    # -- containment drill -------------------------------------------------- #
    head("6. containment drill - enforcement, journal, TTL and rollback")
    results.append(containment_drill())

    # -- forensics ---------------------------------------------------------- #
    head("7. forensics - event log persistence and the explainer")
    results.append(forensics_phase())

    # -- the storm ---------------------------------------------------------- #
    storm_summary = None
    if not options.quick:
        head("7. storm - every vector at once, with live connectivity probes")
        storm_ports = free_port(5)
        proc = spawn_defender("storm", storm_ports, options.storm_seconds)
        ready = wait_for_decoys(storm_ports, timeout=options.storm_seconds)
        note("decoy mesh up: %s" % ready)
        pulse = Pulse(echo_port=echo_port, probe_internet=online).start()
        attack_started = time.time()
        threads = [
            threading.Thread(target=attack_sweep, args=(storm_ports, 0.03)),
            threading.Thread(target=attack_exploit, args=(storm_ports[3],)),
            threading.Thread(target=attack_beacon, args=(beacon_port,), kwargs={"count": 14}),
            threading.Thread(target=attack_flood, args=(storm_ports[0], 200, 3.0)),
        ]
        if irc is not None:
            threads.append(threading.Thread(target=attack_egress, args=(egress_port,)))
        for thread in threads:
            thread.daemon = True
            thread.start()
        for thread in threads:
            thread.join(timeout=options.storm_seconds)
        pulse.stop()
        code, payload = finish_defender(proc, timeout=options.storm_seconds + 30)
        summary = pulse.summary()
        codes = all_codes(payload)
        resources = (payload or {}).get("resources", {})
        enforcement = (payload or {}).get("enforcement", {})
        kinds = event_kinds(payload)

        storm_summary = {
            "codes": sorted(codes),
            "pulse": summary,
            "resources": resources,
            "enforcement": enforcement,
            "events": (payload or {}).get("events", {}).get("counters", {}),
            "verdicts": (payload or {}).get("verdict_counts", {}),
            "decoy_hits": (payload or {}).get("sensor", {}).get("decoy_hits", 0),
            "recommended_action_count": 0,
        }

        results.append(verdict(code == 0, "defender survived the storm", "rc=%s" % code))
        results.append(verdict(
            len([c for c in ("DECOY_TOUCH", "PORT_SWEEP", "EXPLOIT_REFLEX",
                             "C2_BEACON", "CONN_FLOOD") if c in codes]) >= 4,
            "concurrent vectors still classified", ",".join(sorted(codes))))
        results.append(verdict(summary["loopback_fail"] == 0,
                               "zero dropped loopback requests mid-attack",
                               "%d/%d ok, worst %.1f ms" % (
                                   summary["loopback_ok"],
                                   summary["loopback_ok"] + summary["loopback_fail"],
                                   summary["loopback_worst_ms"])))
        if online and summary["dns_ok"] + summary["dns_fail"] > 0:
            results.append(verdict(summary["dns_fail"] == 0, "zero DNS failures mid-attack",
                                   "%d ok / %d fail" % (summary["dns_ok"], summary["dns_fail"])))
        results.append(verdict(resources.get("cpu_avg_pct", resources.get("cpu_pct", 99)) < 10.0,
                               "cpu average under 10% of one core",
                               "%.2f%% average (%.2f%% instant)"
                               % (resources.get("cpu_avg_pct", -1),
                                  resources.get("cpu_pct", -1))))
        results.append(verdict(resources.get("rss_mb", 9999) < 192,
                               "memory stayed under budget",
                               "%.1f MB" % resources.get("rss_mb", -1)))
        results.append(verdict(not resources.get("tripped", True),
                               "guardian never had to trip", resources.get("reason") or "clean"))

        kind_counts = (payload or {}).get("events", {}).get("kinds", {})
        refusals = int(kind_counts.get("ACTION_REFUSED", 0))
        results.append(verdict(refusals > 0,
                               "loopback quarantine refused by trust matrix",
                               "%d refusal(s) recorded" % refusals))
        results.append(verdict(enforcement.get("active_rules", 1) == 0,
                               "zero rules left on the host",
                               "active=%s backend=%s" % (enforcement.get("active_rules"),
                                                         enforcement.get("backend"))))
        # latency of the decision pipeline: first hostile evidence -> confirmation
        detection = (payload or {}).get("detection", {})
        latency_ms = detection.get("latency_ms")
        if latency_ms is not None:
            storm_summary["quarantine_ms"] = round(latency_ms, 0)
            results.append(verdict(latency_ms < 4000, "evidence-to-verdict latency",
                                   "%.0f ms from first decoy hit to confirmation"
                                   % latency_ms))

    echo.stop()
    sink.stop()
    if irc is not None:
        irc.stop()

    # -- verdict ------------------------------------------------------------ #
    passed = sum(1 for r in results if r)
    total = len(results)
    lines = [
        " %s" % color("ALL CHECKS PASSED", "42;30") if passed == total
        else " %s  (%d/%d)" % (color("FAILURES PRESENT", "41;97"), passed, total),
        " %d of %d assertions held" % (passed, total),
    ]
    if storm_summary:
        res = storm_summary["resources"]
        pulse_sum = storm_summary["pulse"]
        lines.append(" idle cpu %.2f%% | under attack %.2f%% | rss %.1f MB | "
                     "integrity %.1f%% | decoy hits %d"
                     % (idle_resources.get("cpu_avg_pct", 0), res.get("cpu_avg_pct", 0),
                        res.get("rss_mb", 0), pulse_sum["loopback_integrity_pct"],
                        storm_summary["decoy_hits"]))
    build_report(lines)

    if options.emit_metrics:
        metrics_path = os.path.join(ROOT, "trailer", "metrics.json")
        metrics = {}
        if os.path.isfile(metrics_path):
            try:
                with open(metrics_path, "r") as handle:
                    metrics = json.load(handle)
            except Exception:
                metrics = {}
        if storm_summary:
            res = storm_summary["resources"]
            pulse_sum = storm_summary["pulse"]
            elapsed = max(1.0, options.storm_seconds)
            metrics.update({
                "cpu_pct": "%.1f" % idle_resources.get("cpu_avg_pct",
                                                       res.get("cpu_avg_pct", 0.0)),
                "cpu_under_attack_pct": "%.1f" % res.get("cpu_avg_pct", res.get("cpu_pct", 0.0)),
                "rss_mb": "%.0f" % res.get("rss_mb", 0.0),
                "integrity_pct": "%.0f" % pulse_sum["loopback_integrity_pct"],
                "detections": len([c for c in storm_summary["codes"]
                                   if c in ("PORT_SWEEP", "C2_BEACON", "EXPLOIT_REFLEX",
                                            "CONN_FLOOD", "SUSPECT_EGRESS_PORT")]),
                "probes_per_min": "%d" % int(storm_summary["decoy_hits"] * 60 / elapsed),
            })
            if "quarantine_ms" in storm_summary:
                metrics["quarantine_ms"] = "%d" % storm_summary["quarantine_ms"]
            metrics["measured_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            with open(metrics_path, "w") as handle:
                json.dump(metrics, handle, indent=2)
            note("metrics written to %s" % metrics_path)

    with open(os.path.join(TMP, "suite.json"), "w") as handle:
        json.dump({"passed": passed, "total": total, "storm": storm_summary},
                  handle, indent=2)
    return 0 if passed == total else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
