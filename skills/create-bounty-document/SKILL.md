---
name: create-bounty-document
description: Fetch and analyze a bug bounty program URL (Hack.cert.pl, Intigriti, YesWeHack, HackenProof, HackerOne, Bugcrowd, etc.) and generate a structured, reward-focused Markdown brief in the private bounties-hunter-vault repository covering in-scope targets, financial reward qualification matrix, strict disqualification/legal guardrails, and recommended harness settings. Input - bounty program URL (and optional attached program rules file).
---
# /create-bounty-document

## Purpose
Transform a bug bounty program policy page into a standardized, machine- and operator-readable Markdown brief (`bounties/<slug>.md` in `michalkonik/bounties-hunter-vault`) optimized to maximize eligible financial rewards while strictly avoiding disqualification or legal violations.

## Workflow
1. **Ingest Program Policy:** Fetch the bounty program URL via `BountyDocumentBuilder` (using public platform APIs, embedded JSON/Next.js data, or HTML text extraction; also accepts operator-attached policy text when a portal requires browser login or presents an anti-bot challenge — never bypasses CAPTCHAs).
2. **Extract Target & Scope:** Identify every in-scope asset (domains, URLs, APIs, mobile apps, repositories, asset tiers) and every explicitly out-of-scope asset.
3. **Document Financial Reward Qualification Matrix:** Enumerate **all** vulnerability classes, severity tiers, and exact payout bands that qualify for financial reward, plus concrete conditions of success (first reporter, reproducible PoC, impact demonstration).
4. **Enforce Disqualification & Legal Guardrails ("What the Pen-Test MUST NOT Do"):** Extract all prohibited techniques (DoS/DDoS, social engineering, physical attacks, credential stuffing, unauthorized data exfiltration/modification, high-rate automated scanning, public disclosure before fix), required custom headers/test accounts, and legal safe-harbor terms.
5. **Generate Harness Configuration:** Emit ready-to-use `ScopeGuard` allowlist entries, recommended `offensive_mode` / `autonomy_mode`, rate limit RPS, and optimal tools & secondary harnesses.
6. **Persist & Sync:** Write `bounties/<slug>.md` and `bounties/<slug>.meta.json` into the private vault repository (`michalkonik/bounties-hunter-vault`) with a `Last Updated` timestamp and push to `origin/main`.
