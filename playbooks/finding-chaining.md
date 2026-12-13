# Playbook: Finding Chaining & Progressive Discovery

## Principle: Turn Intermediate Signals into Reward-Qualifying Findings
High-payout bug bounty awards rarely come from a single isolated scan. They emerge when an agent **connects intermediate discoveries** into a verified, high-impact security finding.

On every planning step and every wave synthesis, inspect your **Previous Discoveries & Findings** and actively look for chains:

## High-Value Chaining Patterns
1. **Recon Asset -> Targeted Vulnerability Verification:**
   - Discovered API routes or JSON endpoints (`/api/v1/...`, `/graphql`, `/swagger.json`) -> follow up with parameter discovery (`arjun`), authenticated object-access verification (`auth_fuzz`), and targeted injection or misconfiguration checks on those exact URLs rather than re-scanning the homepage.
2. **Shadow Subdomain / Side-Door Portal -> Access Control Assessment:**
   - Discovered secondary hostnames, staging portals, admin interfaces, or self-registration endpoints (`surface_intel`, `side_door_probe`) -> pivot follow-up hypotheses directly to those newly discovered in-scope origins (verify they remain within the bounty allowlist first).
3. **Tech Stack & Version Fingerprint -> Precision CVE Verification:**
   - Discovered frameworks, CMS versions, reverse proxies, or database services (`nginx`, `spring`, `wordpress`, `jenkins`, `graphql`, `postgres`, `redis`) -> select targeted `nuclei` template tags or protocol-specific verifiers instead of broad generic sweeps.
4. **Configuration / Client-Side Disclosure -> Backend Impact Verification:**
   - Discovered public configuration files, client-side API keys, GraphQL schemas, or BaaS endpoints (`supabase`, `firebase`, cloud storage) -> verify deterministically whether unauthenticated or cross-tenant data access is permitted.
5. **Low/Medium Signal -> Escalated Impact Chain:**
   - When a probe yields a `SIGNAL_GAIN` or `PROOF_B` exposure (e.g., an exposed internal endpoint, weak auth boundary, or reflected input), synthesize follow-up hypotheses that test whether that weakness combines with another discovered surface to reach a higher-severity qualifying tier (Tier A PoC).
6. **White-Box Source / Sub-Harness Lead Interpretation -> Targeted Exploitation:**
   - When a local repository or unpacked sourcemap tree is available, launch `shannon` (`shannonctl start <url> --repo-path <dir>`) to trace sinks to live exploits.
   - When `shannonctl collect` or `strixctl collect` returns **partial, analysis-only, or `blocked_by_constraints` leads** (with exact `file_path:line`, sink, and endpoint), do **not** treat a non-exploited result as "safe": interpret the constraint (e.g., auth requirement, missing second tenant session, WAF, or indirect parameter flow) and decide whether to verify it directly with `auth_fuzz`, `sqlmap`, `dalfox`, or `http_probe`, or combine it with another finding in the attack graph.
   - When `hexstrike_ai` (`hexstrikectl`) returns advisory recommendations, target profiles, GraphQL/JWT/OpenAPI findings, or workflow plans (`signals.hexstrike_recommendations`, `signals.hexstrike_attack_vectors`, `signals.hexstrike_workflow`), treat them as **structured leads to evaluate** — cross-check them against your live mission graph and verify concrete vulnerabilities deterministically before escalating severity.

## Wave Synthesis Checklist
Before proposing a new wave of hypotheses, explicitly ask:
- Which recent `KEEP` discoveries have **not yet been chained** into a deeper verification step?
- Which **qualifying bounty categories** remain under-explored given the target's real tech stack?
- Can an installed tool or secondary harness (`strix`, `shannon`, `nuclei`, `auth_fuzz`) unlock a deeper check on our hottest lead?
