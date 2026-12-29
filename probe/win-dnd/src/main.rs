//! Throwaway probe: what a Dioxus desktop window on Windows sees for a file drop and a
//! picture paste, with the same handlers as Harmony's chat. Logs to probe.log.
use dioxus::desktop::{Config, WindowBuilder, LogicalSize};
use dioxus::prelude::*;
use dioxus::html::HasFileData;
use std::io::Write;

fn log(line: &str) {
    let path = std::env::var("PROBE_LOG").unwrap_or_else(|_| "probe.log".into());
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

fn main() {
    log("start");
    let window = WindowBuilder::new()
        .with_title("dnd-probe")
        .with_inner_size(LogicalSize::new(800.0, 600.0))
        .with_position(dioxus::desktop::LogicalPosition::new(100.0, 100.0));
    dioxus::LaunchBuilder::desktop()
        .with_cfg(Config::new().with_window(window).with_menu(None))
        .launch(app);
}

const HARMONY_PASTE_JS: &str = r#"
(() => {
  const el = document.getElementById('composer-input');
  if (!el || el.__harmonyPaste2) return;
  el.__harmonyPaste2 = true;
  el.addEventListener('paste', (e) => {
    const d = e.clipboardData;
    const files = [...((d && d.files) || [])];
    if (!files.length) {
      // Nothing readable at all (a copied picture on Linux): ask Rust to look.
      if (d && d.types && d.types.length === 0) dioxus.send({ name: '', data: '', size: 0, probe: true });
      return;
    }
    e.preventDefault();
    for (const f of files) {
      const name = f.name || 'pasted-image.png';
      if (f.size > 26214400) { dioxus.send({ name, data: '', size: f.size }); continue; }
      const r = new FileReader();
      r.onload = () => {
        const s = String(r.result || '');
        const i = s.indexOf(',');
        dioxus.send({ name, data: i >= 0 ? s.slice(i + 1) : '', size: f.size });
      };
      r.readAsDataURL(f);
    }
  });
})();
"#;

#[derive(serde::Deserialize, Debug)]
struct Pasted { name: String, data: String, size: u64, #[serde(default)] probe: bool }

const PASTE_JS: &str = r#"
(() => {
  const report = (tag, e) => {
    const d = e.clipboardData;
    const types = d ? [...(d.types||[])] : null;
    const files = d ? [...(d.files||[])].map(f => f.name + ':' + f.size + ':' + f.type) : null;
    const items = d ? [...(d.items||[])].map(i => i.kind + ':' + i.type) : null;
    dioxus.send({ tag, el: !!document.getElementById('composer-input'), types, files, items, target: (e.target && e.target.id) || '' });
  };
  const el = document.getElementById('composer-input');
  dioxus.send({ tag: 'install', el: !!el, types: null, files: null, items: null, target: '' });
  if (el) el.addEventListener('paste', (e) => report('el-paste', e));
  document.addEventListener('paste', (e) => report('doc-paste', e), true);
  window.addEventListener('drop', (e) => {
    const d = e.dataTransfer;
    dioxus.send({ tag: 'js-drop', el: true, types: d ? [...d.types] : null, files: d ? [...d.files].map(f => f.name + ':' + f.size) : null, items: null, target: (e.target && (e.target.className || e.target.tagName)) || '' });
  }, true);
  window.addEventListener('dragover', (e) => {
    if (window.__ov) return; window.__ov = 1;
    dioxus.send({ tag: 'js-dragover', el: true, types: null, files: null, items: null, target: (e.target && (e.target.className || e.target.tagName)) || '' });
  }, true);
})();
"#;

#[derive(serde::Deserialize, Debug)]
struct Report {
    tag: String,
    el: bool,
    types: Option<Vec<String>>,
    files: Option<Vec<String>>,
    items: Option<Vec<String>>,
    target: String,
}

fn app() -> Element {
    let mut hover = use_signal(|| false);
    let leave = use_hook(|| std::rc::Rc::new(std::cell::Cell::new(0u64)));
    let leave_over = leave.clone();
    let leave_out = leave.clone();
    use_future(move || async move {
        let mut ev = document::eval(PASTE_JS);
        while let Ok(r) = ev.recv::<Report>().await {
            log(&format!("js {r:?}"));
        }
    });
    use_future(move || async move {
        let mut ev = document::eval(HARMONY_PASTE_JS);
        while let Ok(p) = ev.recv::<Pasted>().await {
            log(&format!("harmony-paste name={} size={} data_len={} probe={}", p.name, p.size, p.data.len(), p.probe));
        }
    });
    use_future(move || async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let mut ev = document::eval("dioxus.send(!!document.getElementById('composer-input'))");
        if let Ok(b) = ev.recv::<bool>().await {
            log(&format!("late composer present={b}"));
        }
    });
    rsx! {
        div { style: "display:flex;flex-direction:column;height:100vh;margin:0",
            textarea { id: "composer-input", style: "height:80px", placeholder: "paste here" }
            main {
                style: "position:relative;flex:1;background:#eef",
                ondragover: move |e| {
                    e.prevent_default();
                    leave_over.set(leave_over.get() + 1);
                    let files = e.files();
                    log(&format!("rs dragover files={:?}", files.iter().map(|f| f.path()).collect::<Vec<_>>()));
                    if !files.is_empty() && !*hover.peek() {
                        hover.set(true);
                    }
                },
                ondrop: move |e| {
                    hover.set(false);
                    let files = e.files();
                    log(&format!("rs drop files={:?}", files.iter().map(|f| f.path()).collect::<Vec<_>>()));
                    e.prevent_default();
                    for f in files {
                        match std::fs::read(f.path()) {
                            Ok(b) => log(&format!("rs read ok {} bytes", b.len())),
                            Err(err) => log(&format!("rs read err {err}")),
                        }
                    }
                },
                "drop zone"
                if hover() {
                    div {
                        style: "position:absolute;inset:0;background:rgba(0,0,0,.3)",
                        class: "drop-overlay",
                        ondragleave: move |_| {
                            log("rs overlay dragleave");
                            if std::env::var("PROBE_DEBOUNCE").is_ok() {
                                let gen = leave_out.get() + 1;
                                leave_out.set(gen);
                                let leave_out = leave_out.clone();
                                spawn(async move {
                                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                                    if leave_out.get() == gen { hover.set(false); log("rs overlay hidden"); }
                                });
                            } else {
                                hover.set(false)
                            }
                        },
                        "Drop to attach"
                    }
                }
            }
        }
    }
}
