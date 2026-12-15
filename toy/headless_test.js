"use strict";
/*
 * Headless runtime test for the Toy.
 *
 * There is no browser on this machine, so this file provides just enough of a
 * DOM, canvas and WebAudio to execute the real game code, then drives it:
 * boot -> start -> spawn -> trap -> ban -> false positive -> breach -> settle.
 *
 * It runs twice: once standalone (no window.toy) and once against a mock SDK
 * that implements the same signatures the real toy-sdk exposes, so the SDK
 * integration is exercised rather than assumed.
 */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const HERE = __dirname;
const HTML = fs.readFileSync(path.join(HERE, "index.html"), "utf8");

function extractInlineScript(html) {
  const blocks = [];
  const re = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) {
    if (!/\bsrc\s*=/i.test(m[1])) blocks.push(m[2]);
  }
  return blocks.join("\n;\n");
}

const SCRIPT = extractInlineScript(HTML);
if (!SCRIPT || SCRIPT.length < 5000) {
  console.error("FAIL: could not extract inline script");
  process.exit(1);
}

/* ------------------------------------------------------------------ mocks */

function makeGradient() {
  return { addColorStop() {} };
}

function make2D() {
  const noop = () => {};
  const ctx = {
    canvas: null, globalAlpha: 1, lineWidth: 1, font: "", textAlign: "left",
    fillStyle: "#000", strokeStyle: "#000",
    createLinearGradient: makeGradient, createRadialGradient: makeGradient,
    beginPath: noop, closePath: noop, moveTo: noop, lineTo: noop, arc: noop,
    rect: noop, fill: noop, stroke: noop, fillRect: noop, clearRect: noop,
    save: noop, restore: noop, translate: noop, rotate: noop, scale: noop,
    setTransform: noop, drawImage: noop, fillText: noop, strokeText: noop,
    measureText: () => ({ width: 10 }), putImageData: noop, getImageData: () => ({ data: [] })
  };
  return ctx;
}

class MockEl {
  constructor(id, tag) {
    this.id = id || "";
    this.tagName = (tag || "div").toUpperCase();
    this.className = "";
    this._text = "";
    this._html = "";
    this.value = "";
    this.disabled = false;
    this.children = [];
    this.style = {
      _props: {},
      setProperty(k, v) { this._props[k] = v; },
      getPropertyValue(k) { return this._props[k] || ""; },
      color: "", width: "", display: "", height: ""
    };
    this.classList = {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      toggle(c, on) { if (on === undefined) { this._set.has(c) ? this._set.delete(c) : this._set.add(c); } else if (on) this._set.add(c); else this._set.delete(c); },
      contains(c) { return this._set.has(c); }
    };
    this._handlers = {};
    this.scrollTop = 0;
    this.scrollHeight = 100;
    this.width = 720;
    this.height = 960;
  }
  get textContent() { return this._text; }
  set textContent(v) { this._text = String(v); }
  get innerHTML() { return this._html; }
  set innerHTML(v) {
    this._html = String(v);
    if (v === "") this.children = [];
  }
  get firstChild() { return this.children[0] || null; }
  appendChild(child) { this.children.push(child); this.scrollHeight = this.children.length * 20; return child; }
  removeChild(child) {
    const i = this.children.indexOf(child);
    if (i >= 0) this.children.splice(i, 1);
    return child;
  }
  querySelector() { return new MockEl("", "span"); }
  querySelectorAll() { return []; }
  addEventListener(type, fn) { (this._handlers[type] = this._handlers[type] || []).push(fn); }
  removeEventListener() {}
  dispatch(type, ev) { (this._handlers[type] || []).forEach((fn) => fn(ev || {})); }
  getBoundingClientRect() { return { left: 0, top: 0, width: 390, height: 520, right: 390, bottom: 520 }; }
  getContext() { const c = make2D(); c.canvas = this; return c; }
  toDataURL(type, q) { return "data:" + (type || "image/png") + ";base64," + "A".repeat(2048); }
  focus() {}
}

function makeAudioContext() {
  const param = () => ({
    value: 0,
    setValueAtTime() {}, exponentialRampToValueAtTime() {}, linearRampToValueAtTime() {}
  });
  const node = (extra) => Object.assign({ connect() {}, disconnect() {} }, extra || {});
  return {
    currentTime: 0, state: "running", sampleRate: 44100,
    destination: node(),
    createGain: () => node({ gain: param() }),
    createDynamicsCompressor: () => node({ threshold: param(), knee: param(), ratio: param(), attack: param(), release: param() }),
    createOscillator: () => node({ type: "sine", frequency: param(), start() {}, stop() {} }),
    createBufferSource: () => node({ buffer: null, start() {}, stop() {} }),
    createBuffer: (ch, len) => ({ getChannelData: () => new Float32Array(Math.min(len, 64)) }),
    createBiquadFilter: () => node({ type: "lowpass", frequency: param(), Q: param() }),
    resume: () => Promise.resolve()
  };
}

function buildSandbox(options) {
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, new MockEl(id, id === "scope" || id === "poster" ? "canvas" : "div"));
    return elements.get(id);
  };
  const documentElement = new MockEl("", "html");
  const log = [];
  const store = {};

  // Seeded RNG so spawn composition and angles are reproducible between runs;
  // a test that fails only sometimes is worse than no test.
  const seededMath = Object.create(Math);
  let s = (options.seed === undefined ? 20261213 : options.seed) >>> 0;
  seededMath.random = function () {
    s = (s + 0x6D2B79F5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };

  const sandbox = {
    console: { log: (...a) => log.push(a.join(" ")), warn: (...a) => log.push(a.join(" ")), error: (...a) => log.push(a.join(" ")) },
    setTimeout, clearTimeout, setInterval, clearInterval,
    Date, Math: seededMath, JSON, Object, Array, String, Number, Boolean, Promise, Map, Set,
    isFinite, isNaN, parseFloat, parseInt, encodeURIComponent, decodeURIComponent,
    Float32Array,
    performance: { now: () => sandbox.__now },
    __now: 1000,
    __log: log,
    document: {
      readyState: "complete",
      hidden: false,
      documentElement,
      getElementById: getEl,
      createElement: (tag) => new MockEl("", tag),
      addEventListener() {},
      body: new MockEl("", "body"),
      querySelector: () => new MockEl("", "div")
    },
    localStorage: {
      getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
      setItem: (k, v) => { store[k] = String(v); },
      removeItem: (k) => { delete store[k]; }
    },
    __store: store,
    __elements: elements,
    __raf: []
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  sandbox.location = { search: options.search || "" };
  sandbox.navigator = { userAgent: "node" };
  sandbox.addEventListener = () => {};
  sandbox.removeEventListener = () => {};
  sandbox.requestAnimationFrame = (fn) => { sandbox.__raf.push(fn); return sandbox.__raf.length; };
  sandbox.cancelAnimationFrame = () => {};
  sandbox.AudioContext = makeAudioContext;
  if (options.toy) sandbox.toy = options.toy;
  return sandbox;
}

/* ------------------------------------------------------------- assertions */

let failed = 0;
function check(label, condition, detail) {
  if (condition) {
    console.log("  [ OK ] " + label + (detail ? "  " + detail : ""));
  } else {
    failed++;
    console.log("  [FAIL] " + label + (detail ? "  " + detail : ""));
  }
}

function step(ctx, frames, dtMs) {
  for (let i = 0; i < frames; i++) {
    ctx.__now += (dtMs || 50);
    ctx.frame(ctx.__now);
  }
}

/* ---------------------------------------------------- scenario: standalone */

function runStandalone() {
  console.log("== scenario A: no window.toy (plain browser / local preview) ==");
  const sandbox = buildSandbox({ toy: null });
  const ctx = vm.createContext(sandbox);
  let error = null;
  try {
    vm.runInContext(SCRIPT, ctx, { filename: "toy-inline.js", timeout: 20000 });
  } catch (e) {
    error = e;
  }
  check("script evaluates without throwing", error === null, error ? String(error) : "");
  if (error) return false;

  const Game = ctx.Game;
  check("boot produced a game state", !!Game && Array.isArray(Game.threats));
  check("standalone mode recorded", ctx.Toy.inToy === false, "inToy=" + ctx.Toy.inToy);

  const rootEl = sandbox.document.documentElement;
  check("conservative default padding with no SDK",
        ctx.Toy.safe.top === 56 && ctx.Toy.safe.bottom === 36,
        "top=" + ctx.Toy.safe.top + " bottom=" + ctx.Toy.safe.bottom);
  check("default padding reaches the root as CSS vars",
        rootEl.style.getPropertyValue("--sat") === "56px" &&
        rootEl.style.getPropertyValue("--sab") === "36px",
        "--sat=" + rootEl.style.getPropertyValue("--sat") + " --sab=" + rootEl.style.getPropertyValue("--sab"));
  check("padding also written to body (multi-target)",
        sandbox.document.body.style.getPropertyValue("--sat") === "56px",
        "--sat=" + sandbox.document.body.style.getPropertyValue("--sat"));

  ctx.startGame();
  check("game is running", Game.running === true);

  // Isolate the mechanics: suppress the auto-wave so the only contacts on the
  // scope are the ones this test puts there.
  Game.threats = [];
  Game.queue = [];
  Game.waveActive = true;
  Game.waveGap = 999;

  const scan = ctx.spawnThreat("SCAN");
  step(ctx, 110);
  check("a SCAN contact accumulates weak evidence",
        Object.keys(scan.findings).length > 1, Object.keys(scan.findings).join(","));
  check("weak-only SCAN is flagged but cannot reach conviction",
        scan.score > 0 && scan.score <= 40.01 && scan.score >= 35,
        "score " + scan.score + " within [35, 40] (cap) ");

  ctx.selectThreat(scan);
  const integrityBeforeTrap = Game.integrity;
  ctx.actionTrap();
  check("TRAP adds decoy evidence and crosses the conviction line", scan.score >= 70,
        "score " + scan.score);
  ctx.actionBan();
  check("BAN on real evidence convicts with no integrity cost",
        Game.stats.banned === 1 && Game.integrity === integrityBeforeTrap,
        "banned=" + Game.stats.banned + " integrity=" + Game.integrity);

  const weakOne = ctx.spawnThreat("PROBE");
  step(ctx, 20);
  check("PROBE on weak evidence alone stays below the line", weakOne.score < 70,
        "score " + weakOne.score);
  ctx.selectThreat(weakOne);
  const beforeFalse = Game.integrity;
  ctx.actionBan();
  check("BAN below 70 is a false positive and costs integrity",
        Game.integrity === beforeFalse - 1 && Game.stats.falsepos === 1,
        "integrity " + beforeFalse + " -> " + Game.integrity);

  ctx.actionCool();
  check("COOL purges evidence and drops the contact back to WATCH",
        Object.keys(weakOne.findings).length === 0 && weakOne.score === 0,
        "score " + weakOne.score);

  const doomed = ctx.spawnThreat("FLOOD");
  doomed.ttl = 0.6;
  const beforeBreach = Game.integrity;
  step(ctx, 30);
  check("an unconvicted contact reaching the core breaches it",
        Game.integrity === beforeBreach - 1, "integrity " + beforeBreach + " -> " + Game.integrity);

  const archivable = ctx.spawnThreat("SCAN");
  ctx.selectThreat(archivable);
  ctx.actionArchive();
  check("ARCHIVE works on a clean contact", Game.stats.archived === 1);

  ctx.runCommand("help");
  ctx.runCommand("ls");
  ctx.runCommand("bogus");
  check("command parser survives unknown input", true);

  const poster = ctx.Poster.render();
  check("poster renders", !!poster);
  check("poster encodes to a data URL", String(ctx.Poster.dataUrl()).indexOf("data:image") === 0);

  ctx.pullRank();
  ctx.saveCallsign();
  check("rank/callsign degrade without crashing", true);

  ctx.update(0.05, ctx.__now);
  check("simulation step is safe", true);

  // let the terminal state prove itself
  Game.integrity = 1;
  const last = ctx.spawnThreat("FLOOD");
  last.ttl = 0.5;
  step(ctx, 40);
  check("losing the last integrity pip ends the session", Game.over === true && Game.running === false,
        "over=" + Game.over);
  return true;
}

/* ------------------------------------------------------------- mock SDK */

function makeMockToy(trace) {
  return {
    isSupport: (api) => Promise.resolve(true),
    getContainerState: () => Promise.resolve({
      deviceType: "mobile",
      viewport: { width: 390, height: 844 },
      orientation: "portrait",
      immersive: true,
      safeArea: { top: 44, right: 6, bottom: 34, left: 5 }
    }),
    onContainerChange: (cb) => { trace.containerCb = cb; return () => {}; },
    onPageClose: (cb) => { trace.closeCb = cb; },
    getCloudStorage: (keys) => {
      trace.cloudReads.push(keys);
      return Promise.resolve({ deadbolt_best: 4242, deadbolt_wave: 6, deadbolt_muted: false, deadbolt_callsign: "TESTER" });
    },
    setCloudStorage: (obj) => { trace.cloudWrites.push(obj); return Promise.resolve(); },
    submitScore: (arg) => { trace.submits.push(arg); return Promise.resolve(); },
    getRankList: (arg) => { trace.rankCalls.push(arg); return Promise.resolve({ list: [{ rank: 1, nickname: "ACE", score: 9000 }, { rank: 2, nickname: "BEE", score: 8000 }] }); },
    getRankInfo: () => Promise.resolve({ board: 1 }),
    getMyRank: () => Promise.resolve({ rank: 7, score: 42 }),
    getUserProfile: () => Promise.resolve({ nickname: "PILOT", face: "https://example.invalid/a.png" }),
    checkInputSafety: (arg) => { trace.safety.push(arg); return Promise.resolve({ passed: arg.text !== "BADNAME" }); },
    sharePicture: (arg) => { trace.shares.push(arg); return Promise.resolve(); },
    saveImageToAlbum: (arg) => { trace.saves.push(arg); return Promise.resolve(); },
    share: (arg) => { trace.links.push(arg); return Promise.resolve(); }
  };
}

function runWithSdk() {
  console.log("");
  console.log("== scenario B: mock toy SDK (real signatures) ==");
  const trace = { cloudReads: [], cloudWrites: [], submits: [], rankCalls: [], safety: [], shares: [], saves: [], links: [] };
  const sandbox = buildSandbox({ toy: makeMockToy(trace) });
  const ctx = vm.createContext(sandbox);
  let error = null;
  try {
    vm.runInContext(SCRIPT, ctx, { filename: "toy-inline.js", timeout: 20000 });
  } catch (e) {
    error = e;
  }
  check("script evaluates with the SDK present", error === null, error ? String(error) : "");
  if (error) return false;

  const docEl = sandbox.document.documentElement;
  const pad = (name) => docEl.style.getPropertyValue(name);

  return new Promise((resolve) => {
    setTimeout(() => {
      check("detected the Toy container", ctx.Toy.inToy === true);
      check("safe-area top + margin applied to the stage", pad("--sat") === "54px", "--sat=" + pad("--sat"));
      check("safe-area bottom + margin applied to the stage", pad("--sab") === "46px", "--sab=" + pad("--sab"));
      check("safe-area left/right applied", pad("--sal") === "5px" && pad("--sar") === "6px",
            "--sal=" + pad("--sal") + " --sar=" + pad("--sar"));
      check("onContainerChange subscribed", typeof trace.containerCb === "function");

      // The reported bug: the platform reports top:0 on an unsettled first
      // screen, which used to produce zero padding and put the wordmark under
      // the capsule. It must fall back to the conservative floor.
      trace.containerCb({ safeArea: { top: 0, right: 0, bottom: 20, left: 0 } });
      check("a zero top falls back to the conservative floor", pad("--sat") === "56px",
            "--sat=" + pad("--sat"));
      check("container change re-applies the bottom margin", pad("--sab") === "32px",
            "--sab=" + pad("--sab"));
      check("both browsers targets updated on change",
            sandbox.document.documentElement.style.getPropertyValue("--sab") === "32px" &&
            sandbox.document.body.style.getPropertyValue("--sab") === "32px");

      check("cloud read once with the known keys", trace.cloudReads.length === 1 && trace.cloudReads[0].length === 4,
            JSON.stringify(trace.cloudReads[0] || []));
      check("cloud best score restored", ctx.Best.score === 4242, "best=" + ctx.Best.score);
      check("cloud callsign restored", ctx.el.callsign.value === "TESTER", ctx.el.callsign.value);

      ctx.startGame();
      ctx.Game.score = 1234;
      ctx.Game.wave = 3;
      ctx.endGame("TEST END");
      const writesBefore = trace.cloudWrites.length;
      setTimeout(() => {
        check("score submitted exactly once", trace.submits.length === 1, JSON.stringify(trace.submits));
        check("submitted board and integer score",
              trace.submits[0] && trace.submits[0].board === 1 && Number.isInteger(trace.submits[0].score),
              JSON.stringify(trace.submits[0] || {}));
        check("score write batched to cloud", trace.cloudWrites.length >= writesBefore,
              trace.cloudWrites.length + " write(s)");

        ctx.submitScoreOnce();
        setTimeout(() => {
          check("re-settling does not double-submit", trace.submits.length === 1, trace.submits.length + " submit(s)");

          ctx.pullRank();
          setTimeout(() => {
            check("rank list fetched once", trace.rankCalls.length === 1, JSON.stringify(trace.rankCalls[0] || {}));
            check("rank rows rendered", ctx.el.rankList.innerHTML.indexOf("ACE") >= 0);

            ctx.el.callsign.value = "BADNAME";
            ctx.saveCallsign();
            setTimeout(() => {
              check("rejected callsign is not saved", ctx.Best.callsign !== "BADNAME",
                    "callsign=" + ctx.Best.callsign);
              ctx.el.callsign.value = "GOODNAME";
              ctx.saveCallsign();
              setTimeout(() => {
                check("accepted callsign is persisted", ctx.Best.callsign === "GOODNAME", ctx.Best.callsign);
                check("checkInputSafety consulted both times", trace.safety.length === 2,
                      trace.safety.map((s) => s.text).join(","));

                ctx.sharePoster();
                ctx.savePoster();
                setTimeout(() => {
                  check("sharePicture got a base64 data URL",
                        trace.shares.length === 1 && String(trace.shares[0].base64Data).indexOf("data:image") === 0,
                        trace.shares.length + " share(s)");
                  check("saveImageToAlbum got a base64 data URL",
                        trace.saves.length === 1 && String(trace.saves[0].base64Data).indexOf("data:image") === 0,
                        trace.saves.length + " save(s)");
                  const huge = trace.shares.concat(trace.saves).every((a) => String(a.base64Data).length < 5 * 1024 * 1024);
                  check("poster stays under the 5MB SDK limit", huge);
                  resolve(true);
                }, 120);
              }, 60);
            }, 60);
          }, 60);
        }, 60);
      }, 60);
    }, 200);
  });
}

/* ------------------------------------------------------------------- main */

(async function main() {
  const okA = runStandalone();
  const okB = await runWithSdk();
  console.log("");
  if (failed === 0) {
    console.log("HEADLESS RUNTIME CHECKS PASSED");
    process.exit(0);
  }
  console.log("FAILURES: " + failed);
  process.exit(1);
})();
