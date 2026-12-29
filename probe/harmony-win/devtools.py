"""Throwaway: open the WebView2 DevTools port in this probe build only."""
p = "crates/app/src/main.rs"
s = open(p, encoding="utf-8").read()
old = "    let config = Config::new()\n        .with_window(window)\n"
assert old in s
s = s.replace(old, old + '        .with_windows_browser_args("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection --remote-debugging-port=9222")\n', 1)
open(p, "w", encoding="utf-8").write(s)
