#!/usr/bin/env bash
#
# run-dispatch.sh — execute ONE milestone dispatch in a fresh, SCOPED, headless
# Claude Code instance, leaving the result in the working tree for review.
#
# The inner instance may ONLY edit files and run cargo — NO git, NO network. It
# implements the dispatch and runs `cargo xtask ci`, then STOPS. The DRIVING
# session (the orchestrator) reviews the diff, re-runs the gates, and commits
# locally; the inner instance can neither commit nor push (blast radius = a
# working-tree edit the orchestrator can `git checkout`).
#
# Config mirrors the project's high-quality setup: Opus 4.8 at xhigh effort, plus
# whatever the inherited settings provide (workflows, output styles, plugins).
#
# Usage: scripts/run-dispatch.sh <dispatches/NAME.md>
set -uo pipefail

dispatch="${1:?usage: scripts/run-dispatch.sh <dispatches/NAME.md>}"
if [ ! -f "$dispatch" ]; then
  echo "run-dispatch: no such dispatch file: $dispatch" >&2
  exit 1
fi

mkdir -p .dispatch-runs
log=".dispatch-runs/$(basename "$dispatch" .md).log"

echo "=== run-dispatch :: $dispatch :: $(date -u +%FT%TZ) ===" | tee "$log"
claude -p "$(cat "$dispatch")" \
  --model claude-opus-4-8 \
  --effort xhigh \
  --permission-mode acceptEdits \
  --allowedTools "Edit" "Write" "Read" "Grep" "Glob" "Bash(cargo:*)" \
  --disallowedTools "Bash(git:*)" "WebFetch" "WebSearch" \
  --output-format json 2>&1 | tee -a "$log"
rc=${PIPESTATUS[0]}
echo "=== done (claude exit $rc) :: $(date -u +%FT%TZ) ===" | tee -a "$log"
exit "$rc"
