#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: autocodex-closeout.sh --quality-gates-summary <text> --handoff-note <text> [options]

Logs the handoff and terminates a
replayproxy-autocodex tmux session.

Required arguments:
  --quality-gates-summary <text>  Summary of tests/lints/build checks run
  --handoff-note <text>           Final handoff note

Options:
  --tmux-session <name>           Explicit tmux session to terminate
  --session-prefix <prefix>       Allowed tmux session prefix (default: replayproxy-autocodex)
  --dry-run                       Validate and log only; do not terminate session
  -h, --help                      Show this help text
EOF
}

quality_gates_summary=""
handoff_note=""
tmux_session=""
session_prefix="replayproxy-autocodex"
dry_run=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quality-gates-summary)
      quality_gates_summary="${2:-}"
      shift 2
      ;;
    --handoff-note)
      handoff_note="${2:-}"
      shift 2
      ;;
    --tmux-session)
      tmux_session="${2:-}"
      shift 2
      ;;
    --session-prefix)
      session_prefix="${2:-}"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${quality_gates_summary}" || -z "${handoff_note}" ]]; then
  echo "Both --quality-gates-summary and --handoff-note are required." >&2
  usage >&2
  exit 1
fi

if [[ -z "${tmux_session}" ]]; then
  if [[ -z "${TMUX:-}" ]]; then
    echo "Not running inside tmux. Pass --tmux-session <name> explicitly." >&2
    exit 1
  fi
  tmux_session="$(tmux display-message -p '#S')"
fi

if [[ "${tmux_session}" != "${session_prefix}"* ]]; then
  echo "Refusing to terminate tmux session '${tmux_session}' (does not match prefix '${session_prefix}')." >&2
  exit 1
fi

if ! tmux has-session -t "${tmux_session}" 2>/dev/null; then
  echo "tmux session '${tmux_session}' does not exist." >&2
  exit 1
fi

timestamp="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
final_log="[autocodex-closeout] ${timestamp} session=${tmux_session} quality_gates=\"${quality_gates_summary}\" handoff=\"${handoff_note}\""

printf '%s\n' "${final_log}"
tmux display-message -t "${tmux_session}" "${final_log}"

if [[ "${dry_run}" == "1" ]]; then
  echo "Dry run requested; tmux session '${tmux_session}' was not terminated."
  exit 0
fi

tmux kill-session -t "${tmux_session}"
