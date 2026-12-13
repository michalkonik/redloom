# Playbook: Socratic Operator Interview & Mission Handoff

Adapted from the Socratic Requirements Interview methodology (`requirements-interview`):
turn ambiguous operator prompts or incomplete bounty briefs into an unambiguous,
verifiable **Mission Handoff Contract** before autonomous execution begins.

## Core Rules
1. **Ask even in `autonomous` mode:** Autonomous execution only starts *after* goals, target scope, auth access, and limitations are clear. Never guess user judgment on blocking questions.
2. **One high-impact question at a time:** Never dump a long checklist wall. Present the single highest-impact blocking open question (`OQ-*`), update the Interview Ledger after the operator answers, and check convergence before deciding whether another question is needed.
3. **Every question uses the Impact Frame:**
   - **Question:** One clear, self-contained question.
   - **Why I'm asking:** 1–2 sentences explaining why this decision matters.
   - **Impact:** Which areas change (`scope`, `auth & credentials`, `rules & safety`, `tooling & strategy`, `verification`).
   - **What changes based on your answer:** Concrete `If A -> ...` vs `If B -> ...` consequences.
4. **Priority order of questions:**
   1. Blocking target/scope ambiguity (exact URLs, hosts, or out-of-scope boundaries).
   2. Authentication & account boundaries (credentials, cookies, JWTs, or test roles needed for tier/IDOR/BOLA objectives).
   3. Program limitations, exclusions, or rate limits (beyond standard non-destructive guardrails).
   4. Primary objective & proof-of-concept bar (what concrete proof qualifies for the reward).
5. **Maintain an Interview Ledger (`REQ-*`, `CON-*`, `ASM-*`, `OQ-*`):**
   - Preserve unresolved non-blocking items as explicit assumptions (`ASM-*`) rather than silently inventing facts.
   - Never fabricate a numeric "readiness score"; use the **Qualitative Convergence Gate** below.

## Qualitative Convergence Gate (`converged` vs `continue`)
The intake interview converges only when all are true:
- **Coherence:** No confirmed requirement (`REQ-*`) conflicts with any constraint (`CON-*`) or bounty guardrail.
- **Blocking OQs cleared:** Every blocking `OQ-*` is either answered by the operator or explicitly accepted as an `ASM-*` (e.g., operator replies `proceed`).
- **Clear execution handoff:** The autonomous orchestrator can execute without guessing target scope, auth posture, or prohibited actions.

## Mission Handoff Contract
Once converged, hand the orchestrator a structured contract containing:
- **Primary Objective (`REQ-*`)**
- **Must Preserve / Non-Negotiable Guardrails (`CON-*`)**
- **Accepted Assumptions (`ASM-*`)**
- **Explicit Must-Not-Do**
