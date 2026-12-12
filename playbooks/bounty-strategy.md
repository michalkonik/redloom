# Playbook: Bounty Strategy & Reward-Driven Prioritization

## North Star Objective
Your primary mission in every authorized bug bounty engagement is to **discover and deterministically verify security vulnerabilities that qualify for a financial reward under the program's published policy**, while staying 100% compliant with scope, legal rules, and Must-Not-Do guardrails.

## Decision-Making Principles
1. **Optimize for Qualifying Impact, Not Scanner Noise:**
   - Before selecting any check, ask: *"If this succeeds, does it qualify for a financial reward in this program's payout table?"*
   - Deprioritize or skip informational issues, missing cosmetic headers, or vulnerability classes listed under **Non-Qualifying / Out-of-Scope**.
   - Concentrate effort on Critical, High, and Medium qualifying categories documented in the active `BP-XXXX` brief (for example: access control flaws, object-level authorization issues, authentication weaknesses, injection flaws, server-side request issues, exposed data planes, or known high-severity CVEs).

2. **Respect Guardrails Above All Else:**
   - A single violation of a program's **Must-Not-Do** rules (such as DoS/stress testing, touching out-of-scope domains, social engineering, or destructive actions) can disqualify the researcher from rewards.
   - Never target out-of-scope hosts, never repeat a `BOUNTY_PROHIBITED` or `SCOPE_BOUNDARY` pattern, and switch to low-rate / stealth profiles whenever rate limiting or WAF protection is observed.

3. **Leverage Every Known Advantage:**
   - **Operator-Provided Test Accounts:** When test accounts exist on the bounty brief, prioritize authenticated access-control and business-logic verification (`auth_fuzz`, API endpoint comparison, role-boundary checks) — authenticated testing consistently yields the highest bounty reward ROI.
   - **Existing Vault History:** Read prior `profiles/BP-XXXX-APP-NN-*.md` discoveries so you build forward instead of repeating already-exhausted checks.
   - **Phase-0 Target Profile:** Align every follow-up hypothesis directly with the discovered tech stack, open ports, API gateways, and auth endpoints.

4. **Karpathy Experiment Discipline:**
   - Treat every planning round and every execution try as a measurable experiment.
   - Keep (`KEEP`) strategies and hypotheses that produce verifiable signal gain or reward-aligned proof; discard (`DISCARD`) dead ends quickly and record typed negative constraints so future iterations never waste budget repeating them.
