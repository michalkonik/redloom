---
name: add-bounty-account
description: Attach operator-created test account details (email/username, password, bearer token, role/tier, login URL) to an existing bug bounty program brief (BP-XXXX) in the private bounties-hunter-vault repository so authenticated assessment probes (BOLA, mass assignment, logic abuse, Strix) can leverage valid accounts. Input - Bounty Program ID (BP-XXXX), Profile ID (BP-XXXX-APP-NN), or target URL, plus account credentials/details.
---
# /add-bounty-account

## Purpose
Persist operator-supplied test account credentials and metadata directly inside the target bounty program's private Markdown brief (`bounties/BP-XXXX-<slug>.md` in `michalkonik/bounties-hunter-vault`) so multi-hour assessments and Tier-2 authenticated probes (`auth_fuzz`, `strixctl`) can test authenticated flows, role/tier escalation, and cross-tenant BOLA.

## Usage
```text
/add-bounty-account BP-0001 email=tester1@example.com password=... role=lite login_url=https://app.target.com/login
/add-bounty-account BP-0001-APP-01 username=user_b token=eyJ... role=user_b target=https://app.target.com
```

## Workflow
1. Resolve the target bounty program unambiguously by `BP-XXXX` ID, linked `BP-XXXX-APP-NN` Profile ID, slug, or in-scope URL.
2. Parse structured account fields (`email`, `username`, `password`, `token`, `role`, `login_url`, `target_asset`, `notes`) from the chat message or attached file.
3. Append or update the account row in `## 6. Test Accounts (Operator-Provided)` inside `bounties/BP-XXXX-<slug>.md` and refresh `Last Updated`.
4. Commit and push the updated `.md` brief to the private `michalkonik/bounties-hunter-vault` repository.
5. Make the account details available to subsequent pen-tests referencing `BP-XXXX` or `BP-XXXX-APP-NN`.
