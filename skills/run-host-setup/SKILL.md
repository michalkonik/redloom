---
name: run-host-setup
description: Run AI-orchestrated host diagnostics and first-run setup wizard (`harness doctor` / `harness setup`) on a new machine to download, install, and configure all security assessment tools.
---
# /run-host-setup
- Run `harness doctor` to inspect OS, RAM, disk, Docker, local LLM endpoints, and installed vs. missing tools.
- Run `harness setup` (or open the First-Run Setup Wizard in `http://127.0.0.1:8787`) and provide the local AI model endpoint and model ID first.
- Let the AI model calibrate `config.yaml` for host RAM, step through missing tool provisioning, and troubleshoot any install failure interactively.
