# DEADBOLT SENTINEL

**A single-file, zero-dependency host intrusion sensor and containment engine.**

No `pip install`. No agent to register. No packet capture driver, no promiscuous
NIC, no cloud account, no telemetry leaving the box. One file of Python 3.6+
standard library, on Windows, Linux and macOS.

```
  It does not sniff packets.
  It subpoenas the kernel's connection ledger,
  and it baits the attacker into confessing.
```

Built by [doujiaozh](https://github.com/doujiaozh).

---

## Table of contents

- [Why this exists](#why-this-exists)
- [The five rules](#the-five-rules)
- [Architecture](#architecture)
- [The detectors](#the-detectors)
- [Lifecycle, memory, and shape](#lifecycle-memory-and-shape)
- [Forensics: the log and `--explain`](#forensics-the-log-and---explain)
- [The trust matrix](#the-trust-matrix)
- [Fail-safe design](#fail-safe-design)
- [Measured resource profile](#measured-resource-profile)
- [Install](#install)
- [Usage](#usage)
- [The red-team rig](#the-red-team-rig)
- [Verification status](#verification-status)
- [Limitations, stated plainly](#limitations-stated-plainly)
- [Project layout](#project-layout)
- [Trailer](#trailer)
- [License](#license)

---

## Why this exists

Most "security tools" you can download fall into two camps. Either they are a
100 MB agent that wants kernel drivers and a management server, or they are a
shell script that greps `netstat` output and calls it a day.

`DEADBOLT-SENTINEL` is an attempt at the honest middle: a *sensor-first* host
intrusion engine that costs nothing to deploy, tells you the truth about what is
happening on the wire, and — only when you explicitly arm it — takes one
narrow, reversible action.

The design bias is deliberate and, I think, correct:

> **A security tool that takes your network down has failed harder than the
> attacker it was defending you from.**

Everything below follows from that sentence.

---

## The five rules

**1. Signal before violence.**
Observation and enforcement are separate tiers. The default mode runs no
firewall commands at all — not one. Enforcement is `--enforce`, it is opt-in per
invocation, and it is bounded.

**2. Subpoena, don't sniff.**
We never open a raw socket, never load Npcap, never enable promiscuous mode.
Instead we read what the kernel already knows: `GetExtendedTcpTable` on Windows,
`/proc/net/tcp{,6}` on Linux, `netstat` on BSD. Passive truth. Zero packet
loss. Nothing to break.

**3. Bait beats guesswork.**
Decoy listeners on ports no legitimate client should ever touch turn an
anonymous scan into an attributable, high-confidence event. A hit on a decoy
service is not a heuristic. It is a confession.

**4. Fail open, never fail silent.**
Every enforced rule carries an owner tag, a TTL, and a journal entry. Any
unexpected condition — backend error, exception storm, CPU or memory overrun —
rolls the system back to pure observation and says so out loud.

**5. Trust is structural.**
Loopback, our own addresses, the default gateway, DNS servers, and RFC1918
peers are checked *before every action*, not after. These are not configuration
suggestions; they are preconditions in the code path.

---

## Architecture

```
                    ┌──────────────────────────────────────────┐
                    │  the kernel's own ledger                 │
                    │  Windows  iphlpapi!GetExtendedTcpTable    │
                    │  Linux    /proc/net/tcp{,6}              │
                    │  macOS    netstat -an -p tcp             │
                    └────────────────┬─────────────────────────┘
                                     │  no sniffing, no drivers
        ┌────────────────────────────┼─────────────────────────────┐
        │                            │                             │
        ▼                            ▼                             ▼
┌───────────────┐          ┌──────────────────┐          ┌────────────────┐
│ DECOY MESH    │          │ LEDGER DIFF      │          │ PROCESS        │
│ 9 listeners   │          │ what is *new*    │          │ ATTRIBUTION    │
│ select() only │          │ since last tick  │          │ pid → exe      │
└───────┬───────┘          └────────┬─────────┘          └────────┬───────┘
        │  aggregated, lossless     │                             │
        └───────────────┬───────────┴─────────────────────────────┘
                        ▼
              ┌───────────────────┐
              │  PER-PEER STATE   │   bounded: 4096 peers, 192 events each
              │  decoy hits       │
              │  port dispersion  │
              │  cadence series   │
              │  payload labels   │
              └─────────┬─────────┘
                        ▼
              ┌───────────────────┐
              │   SCORER  0..100  │   probabilistic OR, not a sum
              │  9 detectors      │   weak signals can never convict alone
              └─────────┬─────────┘
                        ▼
              ┌───────────────────┐
              │  TRUST MATRIX     │   loopback / self / gateway / DNS / LAN
              │  structural veto  │   → unactionable, always
              └─────────┬─────────┘
                        ▼
              ┌───────────────────┐        ┌──────────────────────────┐
              │  RESPONDER        │        │  GUARDIAN                │
              │  observe (default)│        │  watches *our own* CPU   │
              │  simulate         │◄───────┤  RSS and tick time       │
              │  stub             │ roll   │  5 strikes → purge+exit  │
              │  netsh/iptables/  │ back   └──────────────────────────┘
              │  pfctl            │
              └─────────┬─────────┘
                        ▼
              tagged rule + TTL + journal + purge-on-exit
```

Three threads, fixed at startup, never spawned per-event:

| thread    | job                                        | blocking primitive      |
|-----------|--------------------------------------------|-------------------------|
| main      | ledger diff, scoring, dashboard, decisions  | `Event.wait(tick)`      |
| `-decoy`  | accept / read / classify decoy traffic      | `selector.select(0.5)`  |
| caller    | none — no thread pool, no per-connection IO | —                       |

---

## The detectors

Scores are combined with a **probabilistic OR** —
`score = 100 × (1 − Π(1 − wᵢ/100))` — rather than a sum. Three weak,
independent signals cannot add up to a false conviction, while one
confession-grade signal stands on its own.

| detector | weight | fires when | why it means something |
|---|---|---|---|
| `DECOY_TOUCH` | 60–96 | a connection lands on a decoy port | nothing legitimate dials port 6379 on your laptop |
| `EXPLOIT_REFLEX` | 52–92 | payload classified as `redis_pwn`, `traversal`, `miner`, `mysql_auth`, `ssh_probe`… | intent, not just reachability |
| `PORT_SWEEP` | 55–95 | ≥3 decoy ports touched within 20 s | reconnaissance has a shape |
| `CONN_FLOOD` | 50–72 | ≥15 conn/s sustained over 5 s (accepted **and** refused) | volume is its own signal |
| `C2_BEACON` | 45–78 | ≥6 connections to one port, cadence CV under a sampling-aware limit | humans jitter, implants don't |
| `SUSPECT_EGRESS_PORT` | 30 | egress to 6667 / 4444 / 31337 / 9050 / stratum ports | weak alone — by design |
| `ENTROPIC_SCAN` | ≤25 | ≥16 destinations, ≥70 % touched exactly once | weak alone — by design |
| `PROC_FANOUT` | ≤30 | one process reached ≥14 distinct peers in 40 s | worm / lateral movement shape |
| `PRIOR_OFFENCE` | ≤30 | decayed reputation from earlier sessions | memory, not evidence |

Two thresholds: **`FLAG ≥ 35`** (record it, tell the operator) and
**`QUARANTINE ≥ 70`** (actionable, subject to the trust matrix).

Signals are combined with a probabilistic OR — but within *two classes*, and
that split is the load-bearing part:

- **Strong signals** are evidence: a decoy hit, an exploit payload, a
  machine-perfect beacon. Any one of them may convict alone.
- **Weak signals** are shape: ledger sweep, entropic scan, suspect egress,
  process fan-out, decayed reputation. They are aggregated among themselves and
  then **capped at 40** — below the quarantine threshold of 70.

The cap is structural, not arithmetic. If weak signals went into the same OR as
evidence, five of them would multiply out to ≈76 and convict a peer that never
did anything. With the cap, however many weak detectors get added later, they
can flag a peer for a human to inspect and they can **never** quarantine one
alone. Folding evidence in on top still works: a prior offence plus a decoy hit
reaches 72 and convicts, which is the correct outcome.

This is enforced by a test that fires all five weak detectors simultaneously and
asserts the score lands at exactly the cap:

```
[PASS] every weak signal can fire at once  LEDGER_SWEEP,SUSPECT_EGRESS_PORT,
                                           ENTROPIC_SCAN,PROC_FANOUT,PRIOR_OFFENCE
[PASS] weak signals cannot reach quarantine  score 40.0, cap 40
[PASS] evidence plus a prior can convict     score 72.0
```

### On beacon detection, specifically

A naive implementation compares the coefficient of variation against a magic
constant. That fails the moment the observation loop samples slower than the
beacon period: a 0.9 s beacon observed by a 0.5 s tick appears alternately
1.0 s and 0.5 s apart, and a perfectly regular implant gets CV ≈ 0.4 and walks
free.

The tolerance is therefore derived from the sampler instead:

```
allowed_cv = min(0.55, 0.12 + 0.75 × tick_seconds / mean_interval)
```

Slow beacons — what real implants actually use, because fast ones get caught —
are measured almost exactly and get a tight leash. Fast beacons get a
proportionally wide allowance so quantisation is not mistaken for jitter.

### On decoy telemetry, and a bug worth confessing

The first version of this tool read decoy events back out of the *display feed*
using an incrementing cursor. That works beautifully until traffic spikes, at
which point the display ring buffer begins discarding entries, the cursor
slides out of alignment, and the sensor silently loses exactly the events it
most needed to see. It passed every test until a flood test was added.

Decoy telemetry now travels on its own aggregated, losslessly drained queue.
The lesson generalised into a rule for the codebase: **never read operational
state out of something that is allowed to be lossy.**

---

## Lifecycle, memory, and shape

Three subsystems sit between the scorer and the enforcer. They exist because a
threshold alone cannot express the things that actually matter operationally.

### Peer lifecycle (hysteresis, not flapping)

`verdict` answers *how bad does this look right now*. That is a gauge, and a
gauge is useless for alerting: a peer oscillating between 30 and 36 crosses the
flag line on every sample and would emit a fresh alert each time.

Every peer therefore also carries an auditable lifecycle:

```
NEW ──▶ WATCH ──▶ FLAG ──▶ HOSTILE ──▶ CONTAINED
          ▲          │         │            │
          │          ▼         ▼            ▼
          └──── COOLING ◀──────┴────────────┘
                   │
                 WATCH        (after cooldown)
```

- **Escalation may skip levels** — a decoy hit goes straight from WATCH to
  HOSTILE, because there is nothing to be gained by waiting.
- **De-escalation must cross a lower exit threshold** (`flag_at − 10`) and then
  survive a cooldown. A peer sitting in the band between the exit and entry
  thresholds holds its state and emits nothing.
- **Alerting is driven by transitions, not levels.** One event on the way up,
  one on the way down. No flapping.
- Every transition is recorded with its reason in a bounded trail, so a report
  can answer "how did this peer get here" rather than "it is at 63.4".

Measured effect: a peer alternating 36/30 across twelve samples produces
**1** transition instead of 12.

### Reputation (memory with a decay curve)

The engine used to forget everything on restart, so a scanner that hammers this
host nightly was a stranger every night. `reputation.json` keeps a bounded,
decaying memory (default half-life: 24 h).

Two constraints keep it from becoming the blacklist that quietly rots:

- the contribution is `PRIOR_OFFENCE`, a **weak** signal, so it is subject to
  the 40-cap and can never convict on its own;
- peers the trust matrix deems unactionable (loopback, self, gateway, DNS) are
  **never remembered**. They generate plenty of hostile-looking traffic during
  testing, and a permanent reputation entry for `127.0.0.1` is both meaningless
  and self-incriminating.

### Process fan-out (worm shape)

A bounded `pid → recent peers` map flags any single process that reaches
≥14 distinct destinations inside 40 s. One process touching many addresses it
has never contacted is lateral movement; a browser touching many addresses it
contacts every day is not, and the window makes that distinction for free.
Reported as `PROC_FANOUT` — weak, capped, needs corroboration.

## Forensics: the log and `--explain`

A detector whose findings evaporate when the window scrolls is a toy. Two
features make the engine investigable after the fact, and they only work
together: the log is worthless if nothing can read it, and the explainer is a
liar if the evidence was never written down.

```bash
# record everything as JSONL
python deadbolt.py --event-log

# what do you know about this address, and why?
python deadbolt.py --explain 45.146.164.110

# tail the recording
python deadbolt.py --history 40
```

### The event log

Append-only JSONL — one object per line, greppable, `tail`-able, readable by
anything that reads text. It records alerts, lifecycle transitions with the
detector weights that caused them, and session boundaries.

The resource contract is the important part, because a logger that costs CPU is
a logger that gets switched off:

| concern | how it is bounded |
|---|---|
| producer latency | `submit()` only appends to a bounded deque under a short lock — the decoy and sensor threads never touch the disk |
| write cost | one buffered pass per tick from the main loop |
| memory | queue capacity is fixed; overflow is **dropped and counted**, and the count is itself written out |
| disk | rotates by size (default 8 MB × 3 generations) |
| failure | any write or rotation error disables the logger permanently and leaves the sensor running — losing the log must never cost you the detector |
| noise | `NEW → WATCH` first-contacts are kept in memory but not persisted, so a busy host does not write a line per stranger |

### `--explain`

Given an address, the explainer assembles what is known from three independent
sources and shows its work:

```
 DEADBOLT SENTINEL :: EXPLAIN  127.0.0.1
 ──────────────────────────────────────────────────────────────────────────
 IDENTITY      loopback
 TRUST         PROTECTED - never acted upon (loopback)
 REPUTATION    none - first time this engine has seen this address
 EVIDENCE      26 record(s) for this address in .../events.jsonl

 DETECTORS FIRED
   DECOY_TOUCH           96.0  x1   strong 8 decoy hit(s) on 5 port(s)
   PORT_SWEEP            71.0  x1   strong 5 decoy ports in 20s
   CONN_FLOOD            50.0  x2   strong decoy 0/s, ledger 33/s

 SCORE RECONSTRUCTION
   weak     0.0           -
   strong  99.4           DECOY_TOUCH,PORT_SWEEP,CONN_FLOOD
   result  99.4   verdict QUARANTINE
   = 99.4 recorded at 2026-12-13 21:40:07 (no drift)

 LIFECYCLE
   21:40:07  NEW       -> FLAG        50.0  score>=35
   21:40:07  FLAG      -> HOSTILE     99.4  score>=70
```

Two details worth calling out:

- **The score is recomputed, not re-guessed.** `--explain` calls the *same*
  `reconstruct_score()` the live scorer uses, from the detector weights recorded
  at the time of the decision, then compares against the logged score. If the
  detector weights have changed since (because the code changed), it says
  `DRIFT` and by how much instead of pretending the old number still holds.
- **It refuses to lie about protection.** The trust matrix is consulted live, so
  an address that could never be acted upon says so plainly rather than showing
  a scary score with no context.

There is a test for the property that makes this trustworthy: the explainer must
reproduce the live scorer's output for the same evidence
(`explain reproduces the live score  76.0 vs 76.0`), and an end-to-end harness
phase attacks a logging defender and then interrogates the recording.

## The trust matrix
Checked *before every action*, in this order. Anything that matches is
unactionable, regardless of score, regardless of flags.

| class | example | verdict |
|---|---|---|
| loopback | `127.0.0.1`, `::1` | never. not even with a score of 100 |
| self | any local interface address | never |
| reserved space | multicast, broadcast, link-local, `0.0.0.0/8`, `240/4` | never |
| allowlist | `--allow 10.4.4.4` | never |
| gateway | parsed from the live routing table | never |
| nameserver | parsed from `ipconfig /all` or `/etc/resolv.conf` | never |
| private LAN | RFC1918 / ULA | never by default (`--allow-private` to override) |
| **everyone else** | | eligible, if they earn it |

This is why the red-team rig can run at full blast without a moment of risk:
every packet it generates is loopback, so the enforcer is structurally
incapable of acting on it, no matter how hostile the traffic looks.

---

## Fail-safe design

The containment tier assumes it will one day be wrong.

```
 ┌─ every rule is TAGGED        DEADBOLT-SENTINEL-<sha1(ip)[:10]>
 ├─ every rule has a TTL        default 600 s, purged on a timer
 ├─ every rule is JOURNALED     %LOCALAPPDATA%\DeadboltSentinel\journal.json
 ├─ every rule is BOUNDED       max 64 concurrent, 12 actions/minute
 ├─ startup sweeps the journal  orphaned rules from a crash are released
 ├─ exit purges everything      atexit + SIGINT + SIGTERM + SIGBREAK
 ├─ a panic file wins           touch <state>/panic.flag → instant purge
 └─ 3 backend failures          enforcer disarms itself permanently
```

Plus a **guardian** watching the tool's own footprint: rolling-average CPU,
resident memory, and per-tick wall time. Five consecutive over-budget samples
and it purges every rule and exits with code `3`. Startup cost is excluded from
the average — otherwise the process would commit suicide on launch, which is a
bug this codebase actually had for one afternoon.

Exit codes are part of the contract:

| code | meaning |
|---|---|
| `0` | clean exit, nothing left behind |
| `2` | bad arguments or config |
| `3` | **fail-safe trip** — resource budget exceeded, rules purged, exited |
| `4` | **fail-safe trip** — 10 consecutive sensor errors, exited |

No infinite retry loops. Nothing that can block forever. Every subprocess call
carries a timeout, runs without a shell, and is never retried in a tight loop.

---

## Measured resource profile

Measured on the development box — Windows 7 SP1 x64, 4 cores, Python 3.11, with
**522 live ledger rows** and ~466 connections at rest. Produced by
`tests/redteam_harness.py --emit-metrics`, not typed by hand.

| metric | value |
|---|---|
| idle CPU (default 1 s tick) | **0.17–0.38 %** of one core, across repeated runs |
| CPU during a concurrent four-vector attack | **0.38–0.77 %** |
| per-tick wall cost | **≈3.2 ms** (2.9 ms of which is the kernel table read itself) |
| resident memory | **26.7–30.2 MB**, flat — all structures are bounded |
| threads | **3**, fixed at startup |
| package dependencies | **0** |
| dropped loopback requests mid-attack | **0 of 28** (worst RTT 11 ms) |
| DNS failures mid-attack | **0 of 10** |
| first hostile evidence → confirmed verdict | **359 ms** |
| rules left on the host afterwards | **0** |

Two numbers are worth explaining, because they look suspicious until you know
why:

- **Idle and under-attack CPU are the same.** That is not a rounding artefact.
  The engine's cost is dominated by reading the connection table, and that cost
  does not grow with attack volume: attacks produce *events*, and events are
  bounded by the same per-peer budgets either way.
- **Scoring is incremental.** Peers with no new telemetry are skipped and
  re-scored on a 5 s rotation, so a host that has been up for a week does not
  pay for peers that went quiet days ago.

---

## Install

There is nothing to install. There is nothing to build.

```bash
git clone https://github.com/doujiaozh/DEADBOLT-SENTINEL.git
cd DEADBOLT-SENTINEL
python deadbolt.py --selftest
```

Requirements: Python **3.6+**. That is the entire dependency list. It runs
from a USB stick, from a directory with no write permission, from inside a
`python -c` one-liner if you are that kind of person.

Enforcement (`--enforce`) needs Administrator on Windows or root on Linux/macOS.
Observation never does.

---

## Usage

```bash
# watch the dashboard (observe only, zero OS side effects)
python deadbolt.py

# one scan, print a report, exit — good for cron / CI / a quick look
python deadbolt.py --once

# JSONL telemetry, one object per tick
python deadbolt.py --json --duration 60

# see exactly what it *would* do, without doing it
python deadbolt.py --dry-run

# record a forensic trail, then interrogate it later
python deadbolt.py --event-log
python deadbolt.py --explain 45.146.164.110
python deadbolt.py --history 40

# actually arm the host firewall (needs elevation)
sudo python deadbolt.py --enforce

# release everything this tool has ever applied, and exit
python deadbolt.py --purge

# run the internal checks
python deadbolt.py --selftest
```

### Options

```
--once                single scan, report, exit
--duration SECONDS    run for N seconds, then report and exit
--json                emit one JSON object per tick on stdout
--report PATH         write a JSON report at exit
--backend NAME        observe | simulate | stub | netsh | iptables | pfctl
--enforce             arm the platform firewall backend
--dry-run             build and journal commands, execute nothing
--no-decoy            disable the decoy mesh entirely
--decoy-ports LIST    comma separated decoy ports
--allow IP            address that may never be acted upon (repeatable)
--allow-private       permit enforcement against RFC1918 peers
--config PATH         JSON config file
--log PATH            append an operational log
--tty-mode MODE       vt | win32 | plain
--event-log [PATH]    record a JSONL event log (default location if omitted)
--event-log-max-mb N  rotate the log at this size (default 8)
--history N           print the last N records and exit
--explain IP          forensic report for one address and exit
--purge               release all recorded rules and exit
--print-config        dump the effective configuration
```

### Dashboard keys

`q` quit · `p` purge every rule now · `h` help.
From another shell: `touch ~/.deadbolt/panic.flag` releases everything on the
next tick, no keyboard required.

### Terminal support

True-colour ANSI where the terminal speaks VT. On Windows 7 `conhost`, which
has no VT support whatsoever, the renderer drops to a raw Win32 console backend
(`SetConsoleTextAttribute` + `WriteConsoleW`) so the dashboard still gets
colour instead of collapsing into monochrome. Piped output degrades to plain
text automatically.

---

## The red-team rig

`tests/redteam_harness.py` mounts five real attacks against a live defender,
each in a fresh process so attribution is unambiguous, then one concurrent
storm with connectivity probes running throughout.

```bash
python tests/redteam_harness.py              # full suite + storm
python tests/redteam_harness.py --quick      # skip the storm
python tests/redteam_harness.py --emit-metrics   # refresh trailer numbers
```

What it fires:

| vector | mechanism | expected verdict |
|---|---|---|
| port sweep | connections across the whole decoy mesh | `DECOY_TOUCH` + `PORT_SWEEP` |
| exploit reflex | real Redis `CONFIG SET`, path traversal, stratum handshake | `EXPLOIT_REFLEX` + payload class |
| C2 beacon | fixed-period check-ins at 1.0 s | `C2_BEACON` |
| connection flood | 140 connections in 2 s | `CONN_FLOOD` |
| suspect egress | outbound to an IRC rendezvous port | `SUSPECT_EGRESS_PORT` |
| containment drill | enforcement + journal + TTL + rollback, in-process | all pass |

**Safety of the rig itself.** Every attack is loopback-only. The defender is
launched with the `stub` backend, so no host firewall rule is ever written.
The rig asserts that the trust matrix *refused* to quarantine loopback — the
protection is verified, not just documented. Repeated runs on a live
workstation produced zero dropped loopback requests and zero DNS failures.

The storm phase is the important one: it proves the tool keeps working *while*
being attacked, which is a much stronger claim than "it recovers afterwards".

### What a passing run looks like

```
  0b. idle profile
  [ OK ] idle cpu under 2% of one core          0.38%

  3. C2 beaconing - machine-cadence check-in to a fixed endpoint
  [ OK ] beacon detected                        codes=C2_BEACON
                                                top=('127.0.0.1', 78.0, 'QUARANTINE')

  7. storm - every vector at once, with live connectivity probes
  [ OK ] defender survived the storm            rc=0
  [ OK ] concurrent vectors still classified    C2_BEACON,CONN_FLOOD,DECOY_TOUCH,
                                                EXPLOIT_REFLEX,PORT_SWEEP,SUSPECT_EGRESS_PORT
  [ OK ] zero dropped loopback requests mid-attack   28/28 ok, worst 11.0 ms
  [ OK ] zero DNS failures mid-attack           9 ok / 0 fail
  [ OK ] cpu average under 10% of one core      0.38% average (0.23% instant)
  [ OK ] memory stayed under budget             26.8 MB
  [ OK ] guardian never had to trip             clean
  [ OK ] loopback quarantine refused by trust matrix  1 refusal(s) recorded
  [ OK ] zero rules left on the host            active=0 backend=stub
  [ OK ] evidence-to-verdict latency            359 ms from first decoy hit

  ALL CHECKS PASSED
  19 of 19 assertions held
```

---

## Verification status

Honesty is cheaper than a CVE. Here is what was actually executed versus what
is implemented and unit-checked.

| component | Windows | Linux | macOS |
|---|---|---|---|
| ledger reader (real packets/rows) | **executed** — `iphlpapi`, live host | implemented, format per procfs docs | implemented, `netstat` parse |
| decoy mesh | **executed** — bind/accept/classify | same code path | same code path |
| scorer + detectors | **executed** — 5 vectors + storm | language-portable, no OS calls | same |
| trust matrix | **executed** | same | same |
| process attribution | **executed** — `QueryFullProcessImageNameW` | `/proc/<pid>/comm` | `ps -o comm=` |
| `netsh` enforcement | command built + verified; **never executed on a live firewall** | — | — |
| `iptables` / `pfctl` enforcement | — | command built + verified | anchor file generated, not applied |
| journal / TTL / purge / rollback | **executed** — stub backend, real journal file | same | same |
| resource guardian | **executed** — incl. a forced trip | same | same |

The real-firewall backends were deliberately never fired during development.
Writing rules to a working machine to prove a demo is exactly the failure mode
this tool is built to avoid. Their argv construction and reversal logic are
covered by `--selftest` and the containment drill instead.

---

## Limitations, stated plainly

- **This is not an antivirus.** It reasons about network behaviour and payload
  reflexes. A kernel-mode rootkit that never opens a socket is invisible to it.
- **The ledger is sampled, not streamed.** Connections shorter than one tick can
  be missed by the diff; the decoy mesh is what covers that gap, which is
  precisely why it exists.
- **Enforcement is per-IP inbound blocking.** It is a deadbolt, not a cage: it
  will not do deep packet inspection, application-layer filtering, or protocol
  normalisation.
- **No encrypted-traffic inspection.** We read metadata and decoy payloads. We
  do not and cannot read your TLS.
- **A determined attacker on the local host can stop the sensor.** Killing a
  user-space process is easy. This tool buys you visibility and a fast
  reversible response, not immutability.
- **Loopback is permanently unactionable.** That is a safety decision, and it
  means a malicious process on the same host gets flagged loudly but is never
  auto-blocked. Read the alerts.

---

## Project layout

```
DEADBOLT-SENTINEL/
├── deadbolt.py                  # the entire tool. one file. zero deps.
├── README.md
├── LICENSE                      # MIT
├── tests/
│   ├── redteam_harness.py       # five vectors + storm + containment drill
│   └── .tmp/                    # per-run reports and defender logs
└── trailer/
    ├── render_trailer.py        # software compositor + synth score
    ├── DEADBOLT-SENTINEL-trailer.mp4
    ├── score.wav                # synthesised from oscillators and noise
    ├── poster.png
    └── metrics.json             # filled in by the harness, rendered into the film
```

---

## Trailer

40 seconds, 1920×1080, 30 fps. Every pixel is computed by `render_trailer.py`:
a numpy/PIL software compositor with a real polar radar sweep and a decaying
phosphor buffer, hand-tracked typography, and a soundtrack synthesised from
oscillators, noise, and a generated impulse response. No stock footage. No
sample packs. The numbers on screen are read from `trailer/metrics.json`, which
the test harness writes after it has actually measured them.

```bash
python trailer/render_trailer.py                # full render
python trailer/render_trailer.py --still 18.4 f.png
python trailer/render_trailer.py --qa stills/   # numeric frame QA
```

---

## License

MIT. Take it, fork it, run it on your own machines, read the code before you
trust it — that is the point of a single file.
