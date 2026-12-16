# pw-auth-express

What this repo is and how to work in it: see README.md.

## Context (shared AI memory)

This repo is the Context project `pw-auth-express` (https://context.razorwire-productions.com), reached through the Context MCP.
- **Start:** `context_pickup(repo: "lukeRWP/pw-auth-express", currentCommit: <git HEAD>)`. Read the last handoffs, the open tasks and the ADRs before planning.
- **While working:** `context_upsert_task` for status changes (put the GH issue number in the title) and `context_record_decision` for real choices and for Luke's rulings, as they happen.
- **End (every session, even mid-task):** `context_log_handoff` with the branch or PR, what you verified, next steps and open questions.
- This repo and its GitHub issues stay the source of truth: Context records what is in flight and why. Never write a secret value into Context, only where it lives.
- The full rules are the pinned prevailing-winds runbook `using-context`.
