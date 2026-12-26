## Summary

<!-- What changes and why. Link the thread or issue. -->

## Bug risks

<!-- Answer each in a line, or write "n/a" and why. Each question is a group of bugs
     Harmony has had: see docs/preventing-bugs.md. -->

- **Two devices, one person:** 
- **Other carriers or late arrival** (catch-up, relay folder, newcomer bundle, link history, direct route): 
- **Quit, restart or offline halfway; removed, left, rejoined; fresh vs reopened store:** 
- **Enforced by every receiver, also against a hostile member; tested at the limit:** 
- **Older and newer builds** (protocol / schema bump?): 
- **App tasks that must outlive a closing component** (`spawn_forever`): 

## Tests

<!-- For a bug fix: the test that failed before the fix. Which new situation does this PR's
     test set up that the suite did not? -->

- [ ] `cargo xtask ci` (fmt, clippy, test, deny)
- [ ] `docs/sync-model.md` and `spec/tla` updated, if this touches syncing
- [ ] Adversarial review done, if `PROTOCOL_VERSION` is bumped
