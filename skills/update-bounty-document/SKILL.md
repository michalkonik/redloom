---
name: update-bounty-document
description: Update, enrich, or revise an existing bug bounty program brief (`bounties/BP-XXXX-<slug>.md`) in the private vault with new operator instructions, authentication/login flows, scope changes, guardrails, reward details, or testing notes — without overwriting unrelated existing sections or launching scans. Triggered explicitly via `/update-bounty-document BP-XXXX ...` or automatically when the operator asks in natural language to add/update/edit/remove information in an existing bounty program brief.
---
# /update-bounty-document

## Purpose
Intelligently merge new operator-provided details into an existing bug bounty program brief (`bounties/BP-XXXX-<slug>.md` and its `.meta.json` in `bounties-hunter-vault`) while preserving all unrelated existing facts, scope items, credentials, and guardrails.

## When to Use
- Explicitly via slash command:
  ```text
  /update-bounty-document BP-0004 Add that the agent can log in as michal.konik.praca@gmail.com to inspect lite-tier endpoints; login sends a temporary code to Gmail.
  ```
- Naturally in chat whenever the operator asks to **add, update, edit, append, clarify, or remove** information in an existing bounty program (`BP-XXXX` or program name/target), such as:
  - *"Add information in the BP-0004 bounty program that..."*
  - *"Update BP-0004 description to note that..."*
  - *"Change the scope / guardrails / objective in BP-0002..."*
  - *"Record in BP-0004 that login uses email OTP..."*

## Workflow
1. **Resolve Target Bounty Program:** Match the existing `BP-XXXX` document by ID, linked profile ID (`BP-XXXX-APP-NN`), slug, file stem, or in-scope URL. If ambiguous or not found, ask the operator which stored bounty program to update — never guess an unrelated program.
2. **AI-Powered Semantic Merge:** Feed the existing bounty metadata and the operator's update instructions to the local orchestrator LLM (`qwen3.8`) so changes are integrated into the right sections (`Program Overview`, `Operator Objective & Custom Brief`, `In-Scope / Out-of-Scope`, `Qualifying Findings`, `Conditions of Success`, `Must-Not-Do Guardrails`, `Test Accounts`, and `Authentication & Testing Notes`) without dropping unrelated existing fields or credentials.
3. **Preserve & Refresh Audit:** Update `Last Updated`, re-run the Program Understanding Audit, and re-render `bounties/BP-XXXX-<slug>.md` locally immediately so the UI shows the latest brief right away.
4. **Daily-Batched Vault Sync:** Trigger `ProfileLibrary.sync_to_remote()` (which batches automated remote commits to once per UTC day while keeping local vault files immediately up to date).
5. **Confirm Clearly Without Launching Scans:** Report the exact list of changes applied (and any practical operational caveats, such as manual OTP/session import needs) — NEVER auto-launch a pen-test just because a bounty document was updated.
