---
name: interview-operator
description: Run a Socratic, impact-framed requirements interview with an Interview Ledger and Qualitative Convergence Gate before launching an assessment mission.
---

# Skill: `/interview-operator`

Use this skill when the operator wants to refine goals, scope, credentials, exclusions, and proof-of-concept criteria before autonomous execution starts.

## Usage
- `/interview-operator <target-url-or-host>`
- `/interview-operator BP-0004`
- `/interview-operator <brief description of what you want to test>`

## Workflow
1. Load any linked vault bounty brief (`BP-XXXX`) or attached `.md` file and audit it for missing or `Unverified from provided context` boundaries.
2. Build an editable **Interview Ledger** (`REQ-*`, `CON-*`, `ASM-*`, `OQ-*`).
3. Ask **one highest-impact blocking question at a time** using the Impact Frame (`Question`, `Why I'm asking`, `Impact`, `What changes based on your answer`).
4. Update the ledger after each reply and run the **Qualitative Convergence Gate** (`converged` vs `continue`).
5. Once converged, produce a **Mission Handoff Contract** and launch autonomous execution.
