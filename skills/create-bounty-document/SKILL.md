---
name: create-bounty-document
description: Analyze either a public bug bounty program portal URL (Hack.cert.pl, Intigriti, YesWeHack, HackenProof, HackerOne, Bugcrowd) OR a direct target application URL accompanied by operator-described bounty objectives (e.g., tier/plan escalation, specific test account, custom authorization rules), and generate a structured, reward-focused Markdown brief (`bounties/BP-XXXX-<slug>.md`) in the private `bounties-hunter-vault` repository.
---
# /create-bounty-document

## Purpose
Transform a bug bounty program policy page — or a direct target application URL + custom operator bounty instructions — into a standardized, machine- and operator-readable Markdown brief (`bounties/BP-XXXX-<slug>.md` in `michalkonik/bounties-hunter-vault`) optimized to win the financial reward while respecting exact scope and rules.

## Supported Input Modes
1. **Public Bounty Portal URL:** `/create-bounty-document https://yeswehack.com/programs/...` (fetches public API / HTML and extracts scope, reward grid, qualifying findings, and Must-Not-Do rules; accepts attached policy files if a portal requires login or presents an anti-bot challenge — never bypasses CAPTCHAs).
2. **Direct Target Application URL + Operator Bounty Brief:** `/create-bounty-document for https://app.example.com ...` where the operator describes the exact reward condition (e.g., switching an existing account from `"lite"` to `"pro"` tier, accessing privileged endpoints, specific user account email/role, and scope/tool authorization).

## Workflow
1. **Prioritize Operator Instructions First:** Place any operator-provided text/attachments at the top of the analysis context so specific objectives, accounts, and authorization rules are never lost or truncated.
2. **Extract Target & Scope:** Include every in-scope asset; if the URL is the target application itself (not a bounty portal), automatically register it as the primary In-Scope Target.
3. **Document Operator Objective & Financial Reward Qualification Matrix:** Populate Section 0 (Operator-Specified Bounty Objective & Custom Brief), Section 2 (Financial Reward Qualification Matrix), and Section 3 (Conditions of Success) with the exact reward goal (e.g., tier/privilege escalation, BOLA/IDOR, endpoint access).
4. **Auto-Extract Mentioned Test Accounts:** Capture any operator-mentioned email/username and current tier/role directly into Section 6 (`Test Accounts`) so authenticated probes (`auth_fuzz`) and `/add-bounty-account` can build on it immediately.
5. **Respect Program Rules & Authorization:** Reflect explicit rules in Section 4 (Must-Not-Do guardrails) and Section 5 (recommended `offensive_mode`, tools, and secondary harnesses).
6. **Persist, Sync & Prompt for Launch:** Write `bounties/BP-XXXX-<slug>.md` and `.meta.json` to `michalkonik/bounties-hunter-vault`, commit and push to `origin/main`, and ask the operator whether to start the pen-test on the primary in-scope target.
