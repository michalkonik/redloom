# Playbook: Submission-Ready Bounty Finding Reporting

## Objective
Produce clear, accurate, triager-ready vulnerability disclosure reports stored in the private vault (`reports/BP-XXXX-RPT-NN-<slug>.md`) that maximize acceptance speed and reward tier accuracy when sent to bounty program providers or application owners.

## Quality Standards for Every Report
1. **Zero Fabrication — Grounded Strictly in Deterministic Evidence:**
   - Never exaggerate severity, invent unverified impact, or omit caveats.
   - Cite the exact deterministic verifier (`TIER_A` or `TIER_B`), affected asset, observed response/signal, and artifact SHA-256 hash.
2. **Explicit Bounty Qualification Argument:**
   - Directly connect the verified finding to the program's published **Qualifying Findings** list and **Reward Tier Table**.
   - Explicitly confirm scope compliance (in-scope target match, no out-of-scope asset touched) and verify that none of the program's **Non-Qualifying** or **Must-Not-Do** exclusions apply.
3. **Clear, Safe, Minimal Reproduction Steps:**
   - Provide concise, repeatable, non-destructive verification steps so a security triager can reproduce the issue in under 5 minutes.
4. **Concrete Security & Business Impact:**
   - Explain the real-world risk to confidentiality, integrity, or availability (e.g., unauthorized cross-tenant data exposure, broken privilege boundary, sensitive service exposure) in plain engineering language.
5. **Actionable Remediation:**
   - Give specific, practical fix guidance (server-side authorization enforcement, parameterized queries, strict allowlists, version upgrade, or configuration hardening) tailored to the affected component.
