---
name: pen-test-social-media-account
description: ToS-compliant account takeover resilience security assessment using local endpoint checks, breach/OSINT exposure, recovery-domain DNS audits, and MFA/OAuth posture verification. Input - platform and account handle/email.
---
# /pen-test-social-media-account

## Purpose
Identify how an attacker could hijack (or previously hijacked) an operator's external social media account **without** probing or brute-forcing third-party platform servers.

## Hard Safety Policy
- By default (`posture` offensive mode) never run automated login attempts, credential stuffing, or active scanning against third-party platform servers (enforced in code by `ScopeGuard`). In `aggressive`/`full-spectrum` offensive mode the operator pre-authorizes active probing of allowlisted platform domains (recorded `written_authorization_ref` required).

## Workflow
1. **Local Endpoint & Browser Session Audit:** Inspect own devices (`osquery` / `local_browser_audit`) for suspicious browser extensions, unauthorized persistence indicators, and exposed profile/cookie stores.
2. **Public Exposure & Reuse Audit:** Check handle/email exposure (`theHarvester`, `sherlock`, breach lookup) to detect credential reuse risk.
3. **Recovery-Chain & Email-Domain Audit:** Verify recovery email domain SPF, DKIM, and DMARC enforcement (`dns_email_audit`).
4. **Guided Session, MFA & OAuth Posture Review:** Verify passkeys/TOTP vs. SMS MFA, active device sessions, connected OAuth apps, and backup codes.
5. Export deterministic Tier B posture findings and prioritized hardening steps.
