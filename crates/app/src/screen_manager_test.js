// Test harness for `SCREEN_MANAGER_JS` (crates/app/src/screen.rs), run by the Rust test
// `screen::tests::screen_manager_*` under Node. It fakes the webview pieces the manager
// touches (document, MediaSource, SourceBuffer, fetch) with a SourceBuffer that behaves
// like the real one where it matters: an append is asynchronous, and appending while one is
// still in flight throws (InvalidStateError). Fetches resolve in an order the test picks.
// Usage: node screen_manager_test.js <manager.js> <scenario>. Exit 0 = pass.
"use strict";
const fs = require("fs");
const [, , managerPath, scenario] = process.argv;

const appended = []; // what the SourceBuffer accepted, as labels
let appendErrors = 0;

class FakeSourceBuffer {
  constructor() { this.updating = false; this.mode = "segments"; this.listeners = {}; this.buffered = { length: 0 }; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  appendBuffer(bytes) {
    if (this.updating) { appendErrors++; throw new Error("InvalidStateError"); }
    this.updating = true;
    appended.push(label(bytes));
    setTimeout(() => { this.updating = false; if (this.listeners.updateend) this.listeners.updateend(); }, 1);
  }
  remove() {}
}
class FakeMediaSource {
  constructor() { this.readyState = "open"; this.listeners = {}; }
  static isTypeSupported() { return true; }
  addEventListener(name, fn) { this.listeners[name] = fn; if (name === "sourceopen") setTimeout(fn, 0); }
  addSourceBuffer() { return new FakeSourceBuffer(); }
}
const video = { muted: false, src: "", currentTime: 0, play() { return Promise.resolve(); } };
global.window = global;
global.document = { getElementById: (id) => (id === "harmony-screen-aa" ? video : null) };
global.MediaSource = FakeMediaSource;
global.URL = { createObjectURL: () => "blob:x" };

// Segment bytes: boxes of 8-byte headers with a one-byte tag after them.
function box(fourcc, tag) {
  const b = new Uint8Array(9);
  new DataView(b.buffer).setUint32(0, 9);
  for (let i = 0; i < 4; i++) b[4 + i] = fourcc.charCodeAt(i);
  b[8] = tag;
  return b;
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
// A keyframe carries ftyp+moov(init tag)+moof+mdat(frame tag); a P-frame moof+mdat.
const key = (n, init = 1) => concat(box("ftyp", 0), box("moov", init), box("moof", n), box("mdat", n));
const delta = (n) => concat(box("moof", n), box("mdat", n));
// Label what was appended: "I<init>+<n>" with an init, "<n>" media only.
function label(bytes) {
  const tags = []; for (let o = 0; o + 9 <= bytes.length; o += 9) tags.push(String.fromCharCode(...bytes.subarray(o + 4, o + 8)) + bytes[o + 8]);
  const moov = tags.find((t) => t.startsWith("moov"));
  const mdat = tags.find((t) => t.startsWith("mdat"));
  return (moov ? "I" + moov.slice(4) + "+" : "") + mdat.slice(4);
}

// fetch: a request resolves once the test has released its id (or failed it), whichever
// of the request and the release comes first.
const requested = new Map(), released = new Map();
function answer(id) {
  const bytes = released.get(id);
  requested.get(id)(bytes ? { ok: true, arrayBuffer: () => Promise.resolve(bytes.buffer) } : { ok: false });
}
global.fetch = (url) => new Promise((resolve) => {
  const id = Number(url.split("/").pop());
  requested.set(id, resolve);
  if (released.has(id)) answer(id);
});
function release(id, bytes) {
  released.set(id, bytes);
  if (requested.has(id)) answer(id);
}
const tick = (ms = 5) => new Promise((r) => setTimeout(r, ms));

eval(fs.readFileSync(managerPath, "utf8"));

// Wait for the appends to settle, then compare. Timers are coarse on some machines
// (about 16 ms per timer on Windows), so wait for up to 2 s for the expected count, then
// a little longer to catch an append that should not have happened.
async function expect(want) {
  const exp = JSON.stringify(want);
  for (let waited = 0; appended.length < want.length && waited < 2000; waited += 10) await tick(10);
  await tick(50);
  const got = JSON.stringify(appended);
  if (got !== exp || appendErrors !== 0) {
    console.error(`appended ${got}, wanted ${exp}; ${appendErrors} append(s) refused`);
    process.exit(1);
  }
}

(async () => {
  await tick(); // let the first push attach... (MediaSource opens lazily)
  const push = (id) => window.harmonyScreen.push("aa", id);
  if (scenario === "out_of_order") {
    // Six frames whose fetches finish in a scrambled order, some while an append runs.
    const segs = { 1: key(1), 2: delta(2), 3: delta(3), 4: delta(4), 5: delta(5), 6: key(6) };
    for (let i = 1; i <= 6; i++) push(i);
    await tick();
    for (const id of [3, 1, 2, 6, 5, 4]) { release(id, segs[id]); await Promise.resolve(); }
    await tick(50);
    // Every frame, in order; the second keyframe's identical init is not appended again.
    await expect(["I1+1", "2", "3", "4", "5", "6"]);
  } else if (scenario === "overlapping_fetches") {
    // The live timing: a frame arrives while the previous frame's fetch is still running,
    // and the later fetch finishes first.
    push(1); release(1, key(1)); await tick(20);
    push(2); push(3);
    release(3, delta(3)); await tick(0);
    release(2, delta(2)); await tick(0);
    push(4); release(4, delta(4));
    await tick(50);
    await expect(["I1+1", "2", "3", "4"]);
  } else if (scenario === "lost_frame") {
    // Frame 3 is lost: 4 and 5 cannot decode without it, so they wait for keyframe 6.
    const segs = { 1: key(1), 2: delta(2), 4: delta(4), 5: delta(5), 6: key(6), 7: delta(7) };
    for (let i = 1; i <= 7; i++) push(i);
    await tick();
    for (let i = 1; i <= 7; i++) { release(i, segs[i] || null); await tick(2); }
    await tick(50);
    await expect(["I1+1", "2", "6", "7"]);
  } else if (scenario === "new_init") {
    // The source changed size: the next keyframe has a different init, which is appended.
    const segs = { 1: key(1, 1), 2: delta(2), 3: key(3, 2), 4: delta(4) };
    for (let i = 1; i <= 4; i++) push(i);
    await tick();
    for (let i = 1; i <= 4; i++) { release(i, segs[i]); await tick(2); }
    await tick(50);
    await expect(["I1+1", "2", "I2+3", "4"]);
  } else {
    console.error("unknown scenario " + scenario);
    process.exit(2);
  }
  process.exit(0);
})();
