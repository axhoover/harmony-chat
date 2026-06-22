//! GATE-ZERO spike, phase 3 (milestone screen-share / M1): prove OUR OWN muxer's bytes
//! render in the real WKWebView — not just ffmpeg's fixture.
//!
//! Drives the actual `harmony-screen` pipeline (synthetic source → all-intra openh264 →
//! hand-rolled fMP4) to produce several self-contained segments, then appends them to a
//! `<video>`/MediaSource in `mode = "sequence"` exactly as the app will. SELF-REPORTING:
//! reports the decoded dimensions; `videoWidth > 0` with no error proves WKWebView accepts
//! our fMP4. Exits on done.
//!
//! Run: `cargo run -p harmony-app --example mse_spike_muxer`

use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
use dioxus::prelude::*;
use harmony_screen::{EncodeConfig, ScreenCapture, ScreenEncoder, SyntheticScreenCapture};

/// Build N self-contained fMP4 segments from the synthetic pipeline.
fn build_segments(n: usize) -> Vec<Vec<u8>> {
    let (w, h) = (320u32, 240u32);
    let mut cap = match SyntheticScreenCapture::new(w, h) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut enc = match ScreenEncoder::new(w, h, EncodeConfig::default()) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    while out.len() < n {
        let Some(frame) = cap.next_frame() else {
            break;
        };
        match enc.encode_frame(&frame) {
            Ok(Some(seg)) => out.push(seg.bytes),
            Ok(None) => continue,
            Err(e) => {
                tracing::error!(target: "mse_spike_muxer", "encode failed: {e}");
                break;
            }
        }
    }
    out
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter("mse_spike_muxer=info,warn")
        .init();
    let window = WindowBuilder::new()
        .with_title("harmony muxer-output spike")
        .with_inner_size(LogicalSize::new(520.0, 420.0));
    dioxus::LaunchBuilder::desktop()
        .with_cfg(Config::new().with_window(window))
        .launch(Spike);
}

#[component]
fn Spike() -> Element {
    use base64::Engine as _;
    let segs: Vec<String> = build_segments(4)
        .iter()
        .map(|s| base64::engine::general_purpose::STANDARD.encode(s))
        .collect();
    let segs_json = serde_json::to_string(&segs).unwrap_or_else(|_| "[]".to_string());

    let js = format!(
        r#"
        const send = (o) => {{ try {{ dioxus.send(JSON.stringify(o)); }} catch (e) {{}} }};
        try {{
          const mime = 'video/mp4; codecs="avc1.42C01E"';
          const segsB64 = {segs_json};
          if (segsB64.length === 0) {{ send({{ step:"done", ok:false, reason:"no segments from pipeline" }}); return; }}
          const toBytes = (b64) => {{ const bin = atob(b64); const u = new Uint8Array(bin.length); for (let i=0;i<bin.length;i++) u[i]=bin.charCodeAt(i); return u; }};
          const segs = segsB64.map(toBytes);
          send({{ step:"segments", count: segs.length, bytes: segs.map(s => s.length), supported: MediaSource.isTypeSupported(mime) }});

          const video = document.getElementById("spike");
          video.muted = true;
          let sawError = null;
          video.addEventListener("error", () => {{ const e=video.error; sawError = e ? (e.code+":"+(e.message||"")) : "unknown"; send({{ step:"video.error", error: sawError }}); }});

          const ms = new MediaSource();
          video.src = URL.createObjectURL(ms);
          ms.addEventListener("sourceopen", async () => {{
            let sb;
            try {{ sb = ms.addSourceBuffer(mime); }} catch (e) {{ send({{ step:"addSourceBuffer.error", error:String(e) }}); send({{step:"done",ok:false}}); return; }}
            try {{ sb.mode = "sequence"; }} catch (e) {{}}
            const appendOne = (bytes) => new Promise((resolve) => {{
              const onEnd = () => {{ sb.removeEventListener("updateend", onEnd); resolve(); }};
              sb.addEventListener("updateend", onEnd);
              try {{ sb.appendBuffer(bytes); }} catch (e) {{ send({{ step:"append.error", error:String(e) }}); resolve(); }}
            }});
            for (let i = 0; i < segs.length; i++) {{
              await appendOne(segs[i]);
              send({{ step:"appended", index:i, videoWidth: video.videoWidth, readyState: video.readyState }});
              video.play().catch(()=>{{}});
              await new Promise(r => setTimeout(r, 100));
            }}
            setTimeout(() => {{
              send({{ step:"final", videoWidth: video.videoWidth, videoHeight: video.videoHeight, readyState: video.readyState, currentTime: video.currentTime, error: sawError }});
              send({{ step:"done", ok: (video.videoWidth > 0 && sawError === null) }});
            }}, 500);
          }});
        }} catch (e) {{ send({{ step:"fatal", error:String(e) }}); }}
        "#,
    );

    use_future(move || {
        let js = js.clone();
        async move {
            let mut eval = document::eval(&js);
            while let Ok(line) = eval.recv::<String>().await {
                tracing::info!(target: "mse_spike_muxer", "REPORT {line}");
                if line.contains("\"step\":\"done\"") {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    std::process::exit(0);
                }
            }
        }
    });

    rsx! {
        div { style: "font-family:system-ui;padding:12px;color:#ddd;background:#1e1f22;",
            h3 { "harmony muxer output → MSE spike" }
            video { id: "spike", width: "320", height: "240", muted: true, autoplay: true, playsinline: true,
                style: "background:#000;border:1px solid #444;" }
        }
    }
}
