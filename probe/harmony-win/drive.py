"""Throwaway: drive a real Harmony build on Windows over WebView2's DevTools port, then
paste a picture into the message box and drop a file on the chat, with real OS input."""
import json, os, subprocess, sys, tempfile, time, urllib.request
import websocket

exe, tag = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
data = tempfile.mkdtemp(prefix="harmony-" + tag + "-")
env = dict(os.environ, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9222",
           HARMONY_DATA_DIR=data, HARMONY_NET="local")
subprocess.run(["reg", "add", r"HKCU\Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments",
                "/v", os.path.basename(exe), "/t", "REG_SZ", "/d", "--remote-debugging-port=9222", "/f"])
proc = subprocess.Popen([exe], env=env)
print(f"[{tag}] started pid {proc.pid}", flush=True)

def ps(*args):
    out = subprocess.run(["powershell", "-STA", "-ExecutionPolicy", "Bypass", "-File",
                          os.path.join(here, "helper.ps1"), *map(str, args)],
                         capture_output=True, text=True, timeout=120)
    return (out.stdout + out.stderr).strip()

url = None
for _ in range(120):
    try:
        pages = json.load(urllib.request.urlopen("http://127.0.0.1:9222/json", timeout=2))
        pages = [p for p in pages if p.get("type") == "page"]
        if pages:
            url = pages[0]["webSocketDebuggerUrl"]; break
    except Exception:
        pass
    time.sleep(1)
print(f"[{tag}] devtools {url} alive={proc.poll() is None}", flush=True)
if not url:
    print(subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True, text=True).stdout[-3000:])
    print(subprocess.run(["tasklist"], capture_output=True, text=True).stdout[-3000:])
    sys.exit(1)
ws = websocket.create_connection(url, suppress_origin=True, timeout=60)
n = [0]
def ev(expr):
    n[0] += 1
    ws.send(json.dumps({"id": n[0], "method": "Runtime.evaluate",
                        "params": {"expression": expr, "awaitPromise": True, "returnByValue": True}}))
    while True:
        m = json.loads(ws.recv())
        if m.get("id") == n[0]:
            r = m.get("result", {})
            if "exceptionDetails" in r:
                return "EXC " + json.dumps(r["exceptionDetails"])[:300]
            return r.get("result", {}).get("value")

def wait(expr, secs=120, what=""):
    end = time.time() + secs
    while time.time() < end:
        v = ev(expr)
        if v and v is not None and not (isinstance(v, str) and v.startswith("EXC")):
            return v
        time.sleep(1)
    print(f"[{tag}] TIMEOUT {what}: body={ev('document.body.innerText.slice(0,600)')!r}", flush=True)
    return None

HELP = """
window.__set = (el, v) => { const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); d.set.call(el, v); el.dispatchEvent(new Event('input', {bubbles: true})); };
window.__btn = (txt) => [...document.querySelectorAll('button')].find(b => b.innerText.trim().startsWith(txt));
true
"""
wait("document.readyState === 'complete' && document.body.innerText.length > 0", 120, "load")
ev(HELP)
print(f"[{tag}] gate: {ev('document.body.innerText.slice(0,300)')!r}", flush=True)
if ev("!document.querySelector('input[placeholder=username]')"):
    ev("{ const b = __btn('New account'); if (b) b.click(); }")
    time.sleep(1)
ev(HELP)
ev("{ __set(document.querySelector('input[placeholder=username]'), 'alex'); for (const p of document.querySelectorAll('input[type=password]')) __set(p, 'correct horse battery 9'); }")
time.sleep(0.5)
ev("document.querySelector('.btn-accent').click()")
print(f"[{tag}] wrote: {wait('!!__btn(\"I wrote it down\")', 300, 'phrase')}", flush=True)
ev("__btn('I wrote it down').click()")
ok = wait("!!document.querySelector('.home .btn-accent')", 120, "home")
ev("document.querySelector('.home .btn-accent').click()")
wait("!!document.querySelector('input[aria-label=\"Space name\"]')", 30, "dialog")
ev("__set(document.querySelector('input[aria-label=\"Space name\"]'), 'probe')")
time.sleep(0.5)
print(f"[{tag}] dialog buttons: {ev('[...document.querySelectorAll(\"#add-space-dialog button\")].map(b=>b.innerText+\"|\"+b.className).join(\" ; \")')}", flush=True)
ev("{ const bs = [...document.querySelectorAll('#add-space-dialog button')].filter(b => !b.classList.contains('tab')); const b = bs.find(b => b.classList.contains('btn-accent')) || bs[bs.length-1]; b.click(); }")
print(f"[{tag}] composer: {wait('!!document.getElementById(\"composer-input\")', 180, 'composer')}", flush=True)
time.sleep(3)
# Close the invite prompt that follows a new space.
for _ in range(3):
    ev("{ const m = document.querySelector('.modal'); if (m) { const b = [...m.querySelectorAll('button')].find(b => /done|close|later|skip|not now/i.test(b.innerText + ' ' + (b.getAttribute('aria-label')||''))); if (b) b.click(); else m.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true})); } }")
    time.sleep(1)
print(f"[{tag}] modal left: {ev('!!document.querySelector(\".modal\")')}", flush=True)
print(f"[{tag}] listener: el={ev('document.getElementById(\"composer-input\").__harmonyPaste')} win={ev('window.__harmonyPaste')}", flush=True)

chips = "document.querySelectorAll('.upload-chip').length"
toast = "(document.querySelector('.toast-msg')||{}).innerText || ''"
# Paste a picture with a real Ctrl+V into the focused message box.
print(f"[{tag}] {ps('front', proc.pid)}", flush=True)
time.sleep(1)
ev("document.getElementById('composer-input').focus()")
print(f"[{tag}] focused: {ev('document.activeElement && document.activeElement.id')}", flush=True)
print(f"[{tag}] {ps('paste-image')}", flush=True)
time.sleep(4)
print(f"[{tag}] PASTE chips={ev(chips)} toast={ev(toast)!r} draft={ev('document.getElementById(\"composer-input\").value')!r}", flush=True)
ev("for (const b of document.querySelectorAll('.upload-chip-remove')) b.click()")
time.sleep(1)

# Drop a PNG from an OLE drag source onto the middle of the chat.
png = os.path.join(here, "drop-me.png")
geo = ev("(() => { const r = document.querySelector('main.feed-wrap').getBoundingClientRect(); const dpr = devicePixelRatio; const top = window.screenY + (window.outerHeight - window.innerHeight); return [Math.round((window.screenX + r.x + r.width/2)*dpr), Math.round((top + r.y + r.height/2)*dpr), dpr]; })()")
print(f"[{tag}] drop at {geo}", flush=True)
print(f"[{tag}] {ps('drag', png, 40, 720, geo[0], geo[1])}", flush=True)
time.sleep(4)
print(f"[{tag}] DROP chips={ev(chips)} toast={ev(toast)!r} overlay={ev('!!document.querySelector(\".drop-overlay\")')}", flush=True)
proc.kill()
