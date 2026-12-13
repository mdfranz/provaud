#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<EOF
Usage: $(basename "$0") [repo-path] [branch]

Push a branch to origin over SSH, reusing an existing ssh-agent socket with
loaded keys when available or starting a temporary ssh-agent otherwise.

Arguments:
  repo-path  Path to the repository or worktree (default: current directory)
  branch     Branch to push (default: current branch in repo-path)

Environment:
  SSH_KEY    Private key to load if no key is loaded (default: \$HOME/.ssh/id_ed25519)
EOF
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  usage
  exit 0
fi

repo="${1:-.}"
branch="${2:-$(git -C "$repo" rev-parse --abbrev-ref HEAD)}"
key="${SSH_KEY:-$HOME/.ssh/id_ed25519}"

if [ "$branch" = "HEAD" ]; then
  echo "error: detached HEAD in $repo; pass a branch name explicitly" >&2
  exit 1
fi

agent_status() {
  if [ -z "${SSH_AUTH_SOCK:-}" ] || [ ! -S "${SSH_AUTH_SOCK}" ]; then
    return 2
  fi
  local rc=0
  ssh-add -l >/dev/null 2>&1 || rc=$?
  return "$rc"
}

rc=0
agent_status || rc=$?

if [ "$rc" -ne 0 ]; then
  candidates=()
  if [ -n "${XDG_RUNTIME_DIR:-}" ]; then
    candidates+=("$XDG_RUNTIME_DIR/ssh-agent.socket")
  fi
  for sock in "$HOME"/.ssh/agent/*; do
    candidates+=("$sock")
  done
  for sock in ${candidates[@]+"${candidates[@]}"}; do
    if [ -S "$sock" ] && SSH_AUTH_SOCK="$sock" ssh-add -l >/dev/null 2>&1; then
      export SSH_AUTH_SOCK="$sock"
      rc=0
      break
    fi
  done
fi

started_agent=0
if [ "$rc" -ne 0 ]; then
  if [ "$rc" -ne 1 ]; then
    eval "$(ssh-agent -s)" >/dev/null
    started_agent=1
    trap 'if [ "$started_agent" -eq 1 ]; then ssh-agent -k >/dev/null; fi' EXIT
  fi
  ssh-add "$key"
fi

git -C "$repo" push -u origin "$branch"
