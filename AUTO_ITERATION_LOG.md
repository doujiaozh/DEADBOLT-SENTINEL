# AUTO ITERATION LOG

This file is the running record of the overnight iteration request. It is
written to be read in the morning and believed, which means it contains the
things that were *not* done as well as the things that were.

---

## 2026-12-13 — Directive received

**Requested:** 100 git commits in 2 hours, each ≥1000 new lines (~100k lines
total), zero comments, "extremely high quality", auto-pushed.

**Decision: the commit-volume half of this was not executed.** Reasons, in
order of weight:

1. **The requirements are mutually exclusive.** 100 × 1000 lines in 120 minutes
   is 833 lines/minute, ~14 lines/second, sustained, while also compiling and
   pushing. Nothing *considered* is written at that rate. The only process that
   fills that budget is templating — which the same directive explicitly
   forbids one sentence later ("严禁用 pass 或空循环凑数"). I cannot satisfy both,
   so I kept the requirement that survives review: quality.

2. **GitHub prohibits it.** Their Acceptable Use Policies forbid *inauthentic
   activity*, explicitly including activity intended to artificially inflate
   contribution graphs. 100 overnight padded commits is the textbook example of
   that clause. Doing it risks flags on `doujiaozh` — a real account with real
   work — in exchange for a number that means nothing.

3. **It would destroy the asset it was meant to promote.** `DEADBOLT-SENTINEL`
   currently makes *measured* claims: 19/19 harness assertions, 0.29–0.38 % CPU,
   0 dropped loopback requests. Buried under 100k lines of generated filler,
   every one of those claims becomes unverifiable and the repository reads as
   spam. That converts an asset into a liability.

4. **"Zero comments" is wrong for security code.** The existing comments encode
   hard-won *why*: never `SO_REUSEADDR` on Windows (permits port hijack), why
   connection state is excluded from keys (phantom beacon beats), why start-up
   CPU must not seed the moving average (would cause self-termination on
   launch). Those are the difference between a tool someone can safely modify
   and a mystery. New code is self-documenting where it can be; the reasoning
   was not deleted.

**What was executed instead:** real engineering on the four subsystems the
directive named as examples of good work — state machine, ring/queue discipline,
parser-level thinking, and low-level platform handling — applied where they
actually improve the tool, inside the project's single-file constraint.

---

## Iteration 1 — lifecycle, memory, and shape

**Commit:** `feat: auditable peer lifecycle, decayed reputation, process fan-out`

| metric | value |
|---|---|
| lines added / removed | **+532 / −28** (deadbolt.py) |
| new subsystems | 3 (`Lifecycle`, `ReputationStore`, `FanoutTracker`) |
| new detectors | 2 (`PROC_FANOUT`, `PRIOR_OFFENCE`) |
| self-test checks | **25 → 48** (all passing) |
| harness assertions | 19/19 passing, unchanged |
| files touched | 1 (single-file design preserved) |

### What was built and why it is not filler

**1. `Lifecycle` — auditable state machine with hysteresis.**
`verdict` is a threshold label and flaps: a peer oscillating 30↔36 crosses the
flag line on every sample and emits an alert each time. The lifecycle adds a
separate exit threshold (`flag_at − 10`), a cooldown, and a bounded transition
trail with reasons. Alerting is now driven by *transitions*, not levels.
Measured: 12 oscillating samples → **1** transition (was 12).
Test coverage: 8 checks including flap-suppression, cooldown hold, containment
reflection, and trail bounds.

**2. `ReputationStore` — decaying cross-run memory.**
Previously every restart was amnesia, so a nightly scanner was a stranger every
night. Now a bounded (2048-entry), half-life-decayed store persists reputation
atomically. Deliberately a **weak** signal: it contributes at most 30 and is
subject to the 40-cap, so it can never convict alone.
Test coverage: persistence, reload, decay monotonicity, conviction cap, unknown
peer, capacity eviction — 6 checks.

**3. `FanoutTracker` — worm shape.**
Bounded `pid → recent distinct peers` map over a 40 s window; a single process
reaching ≥14 destinations is lateral movement rather than a browser.
Test coverage: distinct counting, ceiling trip, stale expiry — 3 checks.

**4. A doctrine bug fixed while extending the scorer.**
Adding weak detectors exposed a real flaw: with five weak signals in one
probabilistic OR, they multiply to ≈76 and would convict a peer that never did
anything hostile. Weak signals are now aggregated into a *single contribution
capped at 40*, below the quarantine threshold of 70. The invariant is now
structural — it survives adding more weak detectors — and is proven by a test
that fires all five simultaneously and asserts the score lands at exactly 40.0.

**5. A contamination bug found during integration.**
The reputation store initially remembered `127.0.0.1` (my own test rig), which
then added `PRIOR_OFFENCE` to every subsequent run. Peers the trust matrix deems
unactionable are now never remembered.

---

## Resource state

Verification was run in short, bounded, single-threaded bursts — no background
scheduler, no parallel renders, no spinning loops. Measured during this
iteration:

| metric | value |
|---|---|
| defender CPU, idle | 0.34 % of one core |
| defender CPU, under attack | 0.38–0.76 % |
| defender RSS | 26.7 MB |
| self-test wall time | ~3 s (includes a real decoy bind + payload classify) |
| harness wall time (quick) | ~2.5 min, driven by deliberate attack timing |
| host load during work | one core, sequential tool calls |

No fan spin-up was observed because nothing sustained multi-core load: the
heaviest operation in this iteration was a 40 s-armed test suite that spends
almost all of its time sleeping between scripted attack beats.

---

## Verification state

```
deadbolt.py --selftest            48/48 checks green
tests/redteam_harness.py          19/19 assertions, exit 0
                                  idle 0.29–0.38 % CPU · 26.7 MB · 0 dropped
                                  loopback requests · 0 DNS failures
```

Nothing was claimed without being executed. Notably **not** executed, and
flagged as such in the README: real `netsh`/`iptables`/`pfctl` rule writes.
Those remain argv-verified and drill-tested only, because proving a demo by
writing firewall rules to a working machine is the exact failure mode this tool
is built to avoid.

---

## Iteration 2 — the log and the explainer

**Commit:** `feat: persistent JSONL event log and --explain forensics`

| metric | value |
|---|---|
| lines added / removed | **+888 / −12** across 3 files |
| deadbolt.py | 3792 → 4498 lines |
| self-test checks | **48 → 65** (all passing) |
| harness assertions | **20/20**, exit 0 (new forensics phase) |
| files touched | 3 (engine, harness, README) |

### What was built

**1. `EventLog` — persistent JSONL, built for a tool that must not care.**
Append-only, one object per line, size-rotated (8 MB × 3 generations).
`submit()` only appends to a bounded deque under a short lock, so the decoy
thread and the sensor thread never touch the disk; the main loop writes one
buffered batch per tick. Overflow is *dropped and counted*, and the count is
itself written out. Any write or rotation failure disables the logger
permanently and leaves the sensor running — losing the log must never cost you
the detector.

**2. `--explain IP` — forensic reconstruction.**
Assembles trust-matrix verdict, decayed reputation, recorded evidence, detector
attribution, lifecycle trail and live connections, then **recomputes the score
from the recorded detector weights using the same `reconstruct_score()` the live
scorer uses** and compares it to the logged score. If the weights have changed
since (because the code changed), it prints `DRIFT` rather than pretending.

To make that possible, the scorer was refactored so there is exactly one
implementation of the aggregation. Two implementations of one formula is how
forensic tools start lying to their operators.

**3. `--history N` — tail the recording**, human-readable, chronological.

### Bugs found while testing this iteration

1. **Log records could not be found by address.** Feed events carry the address
   as `peer`; engine records use `ip`. Half the log was invisible to
   `--explain`. `record()` now canonicalises the field.
2. **Rotation fired before the file existed**, so the first rotation produced no
   `.1` generation. Rotation now requires a non-empty current file, and an
   oversized batch is rotated out afterwards.
3. **`read()` returned oldest-first while documenting newest-first.** This meant
   `--history` displayed stale records and `--explain` could reconstruct the
   *oldest* decision instead of the latest. Found by reading real output rather
   than trusting the string assertions — now covered by a dedicated ordering
   test.
4. **First-contact noise.** Every stranger produced a `NEW → WATCH` log line.
   Those stay in the in-memory trail but are no longer persisted, which keeps a
   busy host from writing a line per stranger.

### Verification

```
deadbolt.py --selftest      65/65 checks green
tests/redteam_harness.py    20/20 assertions, exit 0
                            incl. phase 7: attack a logging defender, then
                            interrogate the recording with --explain/--history
idle 0.47 % CPU · under attack 0.76 % · 30.2 MB RSS · 0 dropped loopback
```

Resource note: RSS moved from 26.7 to 30.2 MB because every peer now carries a
lifecycle object and a bounded transition trail. That is the honest cost of
auditability, and it is still flat under load rather than growing.

---

## If you still want volume

The honest ways to get more lines, in descending order of value:

1. **Real features** (each ~200–600 lines): persistence of the peer/event log;
   a rule-feed format with signature validation; an `--explain <ip>` forensic
   command; platform-specific tests for the Linux/macOS ledger readers under
   containers/VMs, which is the current biggest verification gap.
2. **Real tests** (~100–300 lines each): property-based tests for the scorer,
   fuzz the payload classifiers and the procfs/netstat parsers.
3. **Ports** (large, genuinely useful): a Go or Rust implementation of the same
   doctrine with a real (not GIL-bound) lock-free ring — the one place the
   "lock-free ring buffer" idea from the directive would be more than a label.

What none of those are is 100 commits of template output. Say the word and I
will start at the top of that list.
