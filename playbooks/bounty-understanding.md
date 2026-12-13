# Playbook: Deep Bug Bounty Program Understanding Audit

Adapted from structured specification/PR understanding heuristics (`pr-understanding-question`):
extract every explicit rule from a bounty program AND explicitly expose what the program
page left unspecified instead of silently guessing.

## Anti-Hallucination Rule
- **Never assume missing policy details.** If a critical boundary is not explicitly stated in the fetched page or operator brief, mark it explicitly as **`Unverified from provided context`**.
- **Surface ambiguity before testing:** Every `Unverified from provided context` gap that affects disqualification risk or reward eligibility generates a targeted, impact-framed follow-up question for the operator.

## Six Bounty Understanding Heuristics
Audit every bounty program document across these six dimensions:

1. **Scope & Asset Boundaries**
   - Exact in-scope domains, URLs, APIs, mobile apps, or wildcards vs. explicit out-of-scope assets.
   - Ambiguity check: Are subdomains, staging hosts, or third-party integrations explicitly included or excluded?
2. **Authentication, Accounts & Tier Boundaries**
   - Are self-registered accounts, multi-account IDOR testing, or paid/pro tier boundary checks allowed?
   - Ambiguity check: Does the program require special test-account emails (e.g., `@wearehackerone.com`), or did the operator supply credentials/tokens?
3. **Reward Qualification & Proof-of-Concept Bar**
   - What exact vulnerability classes and severities earn financial rewards vs. get closed as Informative / Out-of-Scope?
   - Ambiguity check: What harmless proof satisfies the program (e.g., reading `whoami`/hostname for RCE, demonstrating a `pro`-only endpoint returning data for a `lite` user)?
4. **Tooling, Automation & Rate-Limit Rules**
   - Are automated scanners, fuzzers, or nuclei allowed? Are there RPS caps or mandatory custom HTTP headers/User-Agents?
   - Ambiguity check: Unstated rate limits default to safe moderate pacing unless the operator confirms otherwise.
5. **Prohibited Actions & Disqualification Traps**
   - Data destruction/modification, accessing other real users' PII, DoS/resource exhaustion, social engineering, or early public disclosure.
6. **Submission & Operational Requirements**
   - Required report format, reproduction steps, language (e.g., Polish vs. English), or edition deadline/active window.
