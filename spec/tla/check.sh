#!/usr/bin/env bash
# Model-check the sync model (docs/sync-model.md) with TLC.
#
# Every configuration has an EXPECTED outcome. "holds" configurations are the
# rules the code follows (or is to follow); "fails" configurations are the old
# or documented-unsafe rules, kept so the model shows it can tell the two apart:
# if one of them ever stops failing, the model no longer captures the bug.
#
# Usage: spec/tla/check.sh [path/to/tla2tools.jar]
# The jar defaults to $TLA2TOOLS or ./tla2tools.jar (TLA+ tools v1.7.4,
# https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4).
set -euo pipefail
cd "$(dirname "$0")"
JAR="${1:-${TLA2TOOLS:-tla2tools.jar}}"
if [ ! -f "$JAR" ]; then
  echo "tla2tools.jar not found (pass its path, or set TLA2TOOLS)" >&2
  exit 2
fi

# module config expected-outcome what
CHECKS=(
  "MCDelivery MCDelivery_account  fails F2: buffer acks per account lose a sibling device's ops"
  "MCDelivery MCDelivery_device   fails F2b: implicit per-device acks lose ops a device sends before it caught up"
  "MCDelivery MCDelivery_explicit holds R2: explicit acks (catch-up cursors) never lose an op"
  "MCBlobs    MCBlobs_edge        fails F1: edge-triggered downloads miss files from other carriers"
  "MCBlobs    MCBlobs_level       holds R1: the download reconciler gets every wanted file"
  "MCBlobs    MCBlobs_keep_late   fails L19: a blob kept only from the next keep-set refresh can be cleaned up first"
  "MCCommits  MCCommits_gossip    fails F8: gossip min-hash forks on a late commit (DEFERRED.md #6)"
  "MCCommits  MCCommits_mixed     fails F9: relay-only and gossip members pick different winners"
  "MCCommits  MCCommits_folder    holds D2: the relay folder as commit sequencer agrees"
  "MCCommits  MCCommits_gossip_late fails F8: without healing, a split from a late commit stays split"
  "MCCommits  MCCommits_heal      holds R18: going back to the fork point for a lower commit converges"
  "MCClocks   MCClocks_fixed      fails L1: one op at a fixed cap pins clocks; later ops are dropped by others"
  "MCClocks   MCClocks_window     fails L1: a cap relative to what each receiver saw splits members"
  "MCClocks   MCClocks_epoch      holds R7: a cap per sending epoch, and a commit past a pinned clock"
)

status=0
for line in "${CHECKS[@]}"; do
  read -r module config expect what <<<"$line"
  out="$(mktemp)"
  meta="$(mktemp -d)"
  if java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto -nowarning \
      -metadir "$meta" -config "$config.cfg" "$module.tla" >"$out" 2>&1; then
    got=holds
  elif grep -qE "is violated|properties were violated" "$out"; then
    got=fails
  else
    echo "ERROR  $config: TLC did not finish" >&2
    cat "$out" >&2
    status=1
    rm -rf "$out" "$meta"
    continue
  fi
  if [ "$got" = "$expect" ]; then
    echo "ok     $config ($expect) - $what"
  else
    echo "WRONG  $config: expected '$expect', got '$got' - $what" >&2
    tail -40 "$out" >&2
    status=1
  fi
  rm -rf "$out" "$meta"
done
exit "$status"
