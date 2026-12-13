# provaud — agent working agreement

Minimal rules for every agent (human-run or autonomous) working in this repo. Iterate here as conventions settle. The spec is [PLAN.md](PLAN.md); when this file and PLAN.md disagree on design, PLAN.md wins.

## No real identifiers

Never put real identifiers in documentation, code, test fixtures, commit messages, issues, bugs, PRs, or comments. This includes:

- names and email addresses of people;
- provider organization, workspace, project, user, and key IDs or hashes;
- key names, labels, hints, and any part of a secret;
- hostnames, IP addresses, and real organization, project, or application names;
- real spend, usage, or country data tied to an account.

Use obvious placeholders (`example-workspace`, `key_EXAMPLE`, `user@example.com`). Live API output is never pasted anywhere: describe the shape or behavior instead. Repository paths needed to run commands are fine.

## Picking up an issue

There is no code yet. Planning changes go directly on `main`; implementation follows the rules below.

Several agents may work in parallel, often on different machines. Before starting:

1. `git pull` on `main`.
2. Read the issue, its comments, and its **blocked by** links
   (`gh api repos/mdfranz/provaud/issues/<n>/dependencies/blocked_by`). Don't start a blocked issue.
3. Check nobody else has it: assignees, recent comments, `gh pr list`, and remote branches
   (`gh api repos/mdfranz/provaud/branches`).
4. Claim it: assign yourself and comment `Agent ID: <id>` and `Agent Name: <claude/codex/opencode/agy>`.
   The ID is a stable per-machine tag that does not reveal the hostname: `hostname | sha256sum | cut -c1-8`.

While working:

- Prefix every issue/PR comment with your `Agent ID` line, so agents can be told apart.
- Comment on the issue when you are blocked, when scope changes, or when you find a plan
  contradiction. Ask there instead of guessing; don't silently redesign.
- One issue = one branch `issue-<n>-<slug>` (a git worktree is fine) = one PR whose body says
  `Closes #<n>`. Never commit directly to `main`.
- Unassign yourself and comment if you stop before finishing.

## Environment

- Use the standard Go toolchain: `go build ./...`, `go test -race ./...`, `go vet ./...`, `gofmt -l .`.
- **Dependencies:** prefer the standard library. Don't add a module version published less than
  2 days ago, and change `go.mod` versions only as an explicit, stated change.
- Lint suppressions name the specific check and give a reason; never a blanket ignore.

## Live testing

Tests in the repo never call a real provider. For manual live checks, source `~/keys/openrouter-admin.sh` if it exists (sets `OPENROUTER_MANAGEMENT_KEY`). Read-only calls only; never print the key or commit its output.

## Definition of done

- `gofmt -l .` prints nothing; `go vet ./...` and `go test -race ./...` pass.
- Issue acceptance checklist ticked; PR description lists anything skipped.
