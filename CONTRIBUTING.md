# Contributing to RedLoom

Thank you for your interest in contributing to **RedLoom**! This guide covers local development setup, architecture invariants, testing, and the pull request workflow.

## Core Safety & Design Invariants

Every contribution MUST preserve these non-negotiable invariants:

1. **Loopback-Only Web UI & Control Plane:** The FastAPI server binds strictly to `127.0.0.1` (non-loopback binds are rejected by `ServerConfig`).
2. **Local-Only LLM Routing:** All LLM calls target local OpenAI-compatible inference endpoints (`llama-swap`, Ollama, LM Studio, vLLM) on loopback. Never introduce cloud API dependencies or telemetry.
3. **Hard Policy & Scope Boundary:** Every network or tool invocation must pass through `ScopeGuard`, rate limits, and `audit.jsonl`.
4. **Deterministic Verification:** Findings are promoted only by deterministic verifiers (`harness/core/verifiers.py`) backed by hashed evidence artifacts — never by LLM self-grading.
5. **No CAPTCHA / Anti-Bot Bypass:** Use operator-assisted login flows when targets enforce CAPTCHAs, 2FA, or SSO.
6. **Active Tool Health Verification:** Tools and sub-harnesses must be actively verified (`READY` / `BROKEN` / `MISSING`) via `HostDoctor` and `tool_discovery.py` rather than directory-existence checks.

## Development Setup

```bash
git clone https://github.com/michalkonik/redloom.git
cd redloom
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Verify your host environment and runnable tools:

```bash
.venv/bin/harness doctor
.venv/bin/harness doctor --json
```

## Running Tests & Benchmarks

Run the unit and integration test suite:

```bash
.venv/bin/pytest -v
```

Validate against the local loopback-only benchmark lab (`OWASP crAPI`, `OWASP Juice Shop`, and XBOW challenges):

```bash
./scripts/bench_up.sh quick
.venv/bin/harness bench --suite quick --dry-run
./scripts/bench_down.sh
```

See [benchmarks/README.md](benchmarks/README.md) for full benchmark lab instructions.

## Pull Request Process

1. Fork the repository and create a feature branch from `main` (e.g., `feat/<short-slug>` or `fix/<short-slug>`).
2. Keep each PR focused on a single cohesive change with accompanying unit/integration tests under `tests/`.
3. Update relevant documentation under `README.md` and `docs/` whenever CLI flags, API endpoints, configuration keys, or adapters change.
4. Ensure tests pass locally before opening your pull request.
5. Describe **what changed**, **why**, and **how you validated it** in the PR description.

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Licensing of Contributions

RedLoom is dual-licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE) for non-commercial use and a separate [Commercial License](COMMERCIAL_LICENSE.md) available via **Firehorse** ([www.firehorse.it](https://www.firehorse.it)). By submitting a pull request, you agree that your contributions may be distributed under both the non-commercial and commercial licenses of RedLoom.
