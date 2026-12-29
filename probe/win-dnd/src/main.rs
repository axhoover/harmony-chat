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
    use_future(move || async move {
        let mut ev = document::eval(PASTE_JS);
        while let Ok(r) = ev.recv::<Report>().await {
            log(&format!("js {r:?}"));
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
                        ondragleave: move |_| { log("rs overlay dragleave"); hover.set(false) },
                        "Drop to attach"
                    }
                }
            }
        }
    }
}
