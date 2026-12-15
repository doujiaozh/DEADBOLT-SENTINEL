# DEADBOLT：赛博哨兵 — B站 Toy

A playable distillation of `deadbolt.py`, the host intrusion engine in the parent
directory. You are the night operator of one machine. Reconnaissance, floods,
trojan probes and C2 callbacks converge on the core; you decide who gets
convicted.

**The game teaches the engine's actual doctrine:**

> Weak signals can flag a peer. Only evidence can convict it.

The scoring in the Toy is not a metaphor — it is the same arithmetic the real
engine runs. Weak detectors aggregate into a single contribution capped at
**40**, strong evidence combines with it probabilistically, and `FLAG = 35`,
`CONVICT = 70`. A port scan driven only by ledger telemetry therefore stalls at
exactly 40 and can never be convicted, no matter how long you stare at it. You
have to **TRAP** it — bait it onto a decoy port — to earn the `DECOY_TOUCH` and
`EXPLOIT_REFLEX` evidence that crosses the line.

That is the same reason the real tool refuses to ban on weak signals, and the
same reason banning early in the game costs you core integrity: you fired on a
suspect, not on a hostile.

## Play

| action | effect |
|---|---|
| tap a blip | select the contact and open its dossier |
| **诱捕 TRAP** | route it to a decoy port: adds `DECOY_TOUCH` + a classified payload. Limited charges. |
| **冷却 COOL** | purge its evidence and drop it to `COOLING`. Use it when you suspect a false alarm. |
| **封禁 BAN** | convict it. Clean above 70. Below 70 it is a **false positive** — core integrity −1. |
| **归档 ARCHIVE** | housekeeping on a contact under 35. Small score, no risk. |

Keyboard: `T` trap, `C` cool, `B` ban, `A` archive, `Tab` cycle targets,
`Esc` deselect. Or type commands in the console strip:
`TRAP 45.1.2.3`, `BAN`, `COOL`, `LS`, `NEXT`, `HELP`.

Losing all three integrity pips ends the run. Score rewards conviction with
combo multipliers, clearing waves, and correct housekeeping.

## Lifecycle

Contacts walk the same state machine as the engine — `NEW → WATCH → FLAG →
HOSTILE → CONTAINED`, with `COOLING` in between — including the hysteresis band
that stops a score wobbling across 35 from flapping the alert state.

## B站 Toy SDK integration

Every call is wrapped and degrades to a standalone game in a plain browser:

- **Safe area** — `getContainerState()` sets `paddingTop/Bottom` and left/right
  margins from `safeArea`, and `onContainerChange()` re-applies it live on
  rotation. Falls back to zero padding off-platform.
- **Cloud storage** — one batched `getCloudStorage` at boot, one batched
  `setCloudStorage` at settlement / `visibilitychange` / `onPageClose`. Never
  per frame, never per click. `307044` triggers exponential backoff plus an
  explicit player-facing notice, never an immediate retry.
- **Leaderboard** — `submitScore({board: 1, score})` once per settlement, integer
  score. `getRankList` / `getMyRank` only fire from buttons; there is no polling
  anywhere in the file (no `setInterval` at all).
- **Profile** — `getUserProfile()` only on a user gesture, anonymous callsign
  fallback. Custom callsigns go through `checkInputSafety` with
  `passed / rejected / unavailable` all handled distinctly.
- **Share** — canvas poster → `sharePicture({base64Data})` /
  `saveImageToAlbum({base64Data})`, each behind `isSupport`, kept well under the
  5 MB base64 ceiling by encoding to JPEG and downshifting quality.

All audio, radar, particles and type effects are generated at runtime
(WebAudio oscillators and noise; canvas geometry). No external assets beyond the
platform SDK itself.

## Build & verify

```bash
python make_cover.py        # regenerate cover_1200x900.png (procedural, PIL)
python make_icon.py         # regenerate icon_500x500.png (1:1 mark, 2x supersampled)
python check_toy.py         # HTML/JS static checks + node --check on inline JS
node   headless_test.js     # 40 runtime assertions: DOM/canvas/WebAudio harness
python selftest.py          # build zip, validate packaging, serve over HTTP
```

`selftest.py` is the release gate: it builds `deadbolt-toy.zip`, asserts the
entry `index.html` is under the platform's 1 MB limit, rejects forbidden
extensions and absolute paths, then serves the extracted bundle over real HTTP
and fetches every reference. It exits non-zero on any failure.

Artifact: `deadbolt-toy.zip` — a single `index.html` at the archive root,
~23 KB compressed / 80 KB uncompressed.
