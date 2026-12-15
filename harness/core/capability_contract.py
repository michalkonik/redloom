"""Capability contracts: what each tool can PROVE, what it NEEDS first, and when it is USELESS.

Why this module exists
----------------------
`TOOL_CAPABILITY_DESCRIPTIONS` says what a tool *is*. A planner that only knows what a tool is
still cannot answer the two questions that decide whether an iteration is spent or wasted:

1. **What can this tool prove here?** Every candidate finding must pass
   `DeterministicVerifier.verify_candidate` (Dual-Proof Standard: a tool never certifies itself).
   A tool whose emitted `verifier_type` has no branch in that verifier produces *evidence*, not
   findings — no matter how many times it is re-run.
2. **What must already be true?** Preconditions (a replayable session, a second identity, a live
   OAST listener, local source, a spec, RAM headroom ...) and, just as important, what the failure
   looks like when they are not — so a retry with identical arguments is recognisably pointless.

The `proof_ceiling` of a contract is *derived from the verifier's actual dispatch table*, never
from aspiration: `tests/test_capability_contract.py` fails the build if a contract advertises a
`verifier_type` the verifier cannot currently produce. The description cannot drift from the
mechanism silently.

Vocabulary (shared with the prompt text, so the model sees exactly these tokens)
-------------------------------------------------------------------------------
* `proves`   — `verifier_type@TIER_A|TIER_B|NONE`: what this tool can turn into a certified
               finding. `NONE` means evidence-only: it feeds other tools, it cannot earn a bounty.
* `needs`    — precondition codes, see `PRECONDITIONS`. Codes are also the runtime fact keys
               (`runtime_facts`), so `unmet_needs()` can turn prose into a decision.
* `useless_when` — anti-conditions: observations under which invoking this tool cannot advance
               the reward goal, i.e. a wasted iteration.
* `cost`     — rough wall-clock / request pressure, so budget-impacting tools are chosen knowingly.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Proof vocabulary — mirrors DeterministicVerifier dispatch (verified by tests)
# ---------------------------------------------------------------------------

TIER_A = "TIER_A"
TIER_B = "TIER_B"
NONE = "NONE"

#: verifier_types that `verify_candidate` can certify as TIER_A (demonstrated impact).
#: These are the types the verifier can EMIT.  A tool may honestly claim a weaker type
#: (oast_daemon says `oob_callback_unverified`); when the verifier recomputes provenance and
#: accepts, it re-labels the finding with the strong type below, which is also the only type the
#: reward gate in benchmark.py credits for out-of-band proof.
CERTIFIABLE_TIER_A: frozenset[str] = frozenset(
    {
        "http_auth_bypass_diff",
        "bola_cross_identity_diff",
        "mass_assignment_readback",
        "logic_abuse_readback",
        "race_state_diff",
        "strix_poc_validated",
        "shannon_exploit_verified",
        "sqli_data_read",
        "db_direct_access",
        "file_read_sha256",
        "wifi_lease_connectivity",
        "oob_callback_confirmed",
    }
)

#: verifier_types certifiable as TIER_B (exposure / advisory posture, usually below the reward bar
#: on bug-bounty programs that require demonstrable impact).
CERTIFIABLE_TIER_B: frozenset[str] = frozenset(
    {
        "cve_kev_match",
        "exposed_port_or_service",
        "tls_crypto_weakness",
        "secret_or_sast_match",
        "account_posture_exposure",
    }
)

#: Emitted by real tools today but with no verifier branch yet -> candidates are dropped.
#: Kept here (not deleted) so descriptions stay honest and the gap is visible to the planner.
UNCERTIFIABLE_TODAY: frozenset[str] = frozenset(
    {
        "jwt_config_audit",
        "jwt_weak_secret",
        "jwt_auth_bypass",
        "api_schema_error",
        "whitebox_callgraph_sink",
        "autorize_diff",
    }
)


# ---------------------------------------------------------------------------
# Preconditions (codes double as runtime-fact keys)
# ---------------------------------------------------------------------------

PRECONDITIONS: dict[str, str] = {
    "target_reachable": (
        "the target (or the specific endpoint under test) answers at the HTTP/TCP level; "
        "if unmet every tool returns NO_SIGNAL or CONNECTION_ERROR, which is a scope/DNS fact, not a finding"
    ),
    "session_identity": (
        "the mission session vault holds at least one replayable authenticated identity "
        "(or the tool can bootstrap one); if unmet auth-dependent tools exit AUTHZ_DENIED / AUTH_WALL "
        "and re-running with the same args changes nothing"
    ),
    "second_identity": (
        "a *distinct* second identity is available (different user/tenant/role); differential oracles "
        "(BOLA, authz matrix, mass-assignment escalation) need two vantage points to compare — if unmet "
        "they return NO_SIGNAL, which is not a negative result, so mint a second account (or replay a "
        "captured second session) before spending an iteration here"
    ),
    "captured_identity_labels": (
        "the mission traffic capture holds requests labelled per identity (--account-label / "
        "--b-label, default account_a / account_b); the matrix engine replays *captured* "
        "templates: if unmet (empty or single-label capture) it has no baseline/attacker pair to "
        "diff and returns NO_SIGNAL, which is not a negative result"
    ),
    "mission_capture_nonempty": (
        "the mission request manifest holds at least one captured raw request; if unmet, "
        "manifest-driven tools (http_replay, poc_sandbox_exec) exit 0 with nothing to do -- a "
        "cheap-looking iteration that proves nothing"
    ),
    "jwt_in_hand": (
        "a token exists in the session vault or request capture; if unmet the tool has nothing to "
        "decode and exits with a usage error, so authenticate or capture traffic first"
    ),
    "openapi_spec": (
        "an OpenAPI/Swagger/GraphQL schema was discovered "
        "(deep_profiler/browser_crawler/http_probe capture) and passed to the tool; if unmet "
        "there is nothing to generate requests from, so the run yields zero tests and zero "
        "findings rather than a clean verdict"
    ),
    "local_source": (
        "an authorized source tree or recovered source maps exist on local disk (--repo-path); if "
        "unmet, static tools on an empty tree exit 0 with zero findings, which is "
        "indistinguishable from 'clean'"
    ),
    "oast_listener_live": (
        "the interactsh listener for THIS mission is running and its payload host is assigned "
        "(signals.listener_live=true, payload_incomplete=false); if unmet no NEW callback can "
        "arrive even when the vulnerability exists, so a poll can only re-report what the daemon "
        "already stored for this mission"
    ),
    "oast_canaries_registered": (
        "at least one canary label has been minted for this mission (artifacts/oast/canaries.json "
        "is non-empty); if unmet there is no label any callback could carry, so poll/events are "
        "empty by construction and the verifier would have nothing to attribute a callback to -- "
        "mint canaries first"
    ),
    "injection_surface_known": (
        "a concrete parameter/endpoint plus payload class is known (e.g. a URL-fetch param for "
        "SSRF, a command field for DNS exfil); if unmet, planting canaries 'anywhere' spends the "
        "whole poll window for nothing"
    ),
    "state_changing_endpoint": (
        "a non-idempotent state-changing endpoint exists whose effect is observable through a "
        "read-back GET; the race verifier requires before_state/after_state: if unmet, a read- "
        "only endpoint can never certify no matter how many packets you race"
    ),
    "egress_allowed": (
        "the *target* can make outbound calls (DNS/HTTP) and this host can reach the OAST "
        "platform; if unmet a target cannot call back even when the blind injection worked, so "
        "silence proves nothing"
    ),
    "docker_available": (
        "a usable Docker daemon plus the harness image; if unmet the sub-harness exits "
        "INTEGRATION_UNAVAILABLE before it ever touches the target"
    ),
    "write_consent": (
        "the runner appends --allow-write only while scope allow_intrusive AND program writes AND "
        "mission writes are all on; you cannot grant it by passing the flag yourself (the runner "
        "strips and re-adds it): if unmet, a write-verb tool sends the read part only and says "
        "nothing about the write"
    ),
    "ram_headroom": (
        "free RAM above the heavy-harness gate; if unmet the runner fast-skips with DEFERRED_RAM "
        "and no work happens, so spend a light probe first and come back when RAM frees"
    ),
    "waf_clear": (
        "no active WAF/rate-limit cooldown for this tool+target; if unmet (still cooling) the "
        "runner skips the try with RATE_LIMITED and the only useful move is a different layer, "
        "not a retry"
    ),
    "lan_scope_authorized": (
        "the assessment scope actually contains LAN/WiFi/SMB surface and the operator authorized "
        "intrusive local access; if unmet (a remote web app), these tools see no surface at all "
        "and the try is pure cost"
    ),
    "ai_endpoint_in_scope": (
        "the target itself exposes an LLM/AI endpoint to red-team; if unmet, prompt-injection "
        "scanners on a plain REST API have no attack surface to aim at"
    ),
    "binary_present": (
        "the tool binary is resolvable on this host (PATH or ~/.tools, or inside kali-run); if "
        "unmet the runner caches the miss and fast-skips with TOOL_UNAVAILABLE"
    ),
}


# ---------------------------------------------------------------------------
# Contract record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CapabilityContract:
    """What one tool can prove, what it needs, and when invoking it is pointless."""

    proves: tuple[str, ...] = ()
    evidences: tuple[str, ...] = ()
    needs: tuple[str, ...] = ()
    useless_when: tuple[str, ...] = ()
    cost: str = ""
    #: Extra decision guidance that is not an anti-condition (how to spend the tool well).
    use_for: str = ""
    notes: tuple[str, ...] = field(default=(), hash=False)  # type: ignore[assignment]

    def proof_ceiling(self) -> str:
        types = {p.split("@", 1)[0] for p in self.proves}
        if any(p.endswith("@" + TIER_A) for p in self.proves) and types & CERTIFIABLE_TIER_A:
            return TIER_A
        if any(p.endswith("@" + TIER_B) for p in self.proves) and types & CERTIFIABLE_TIER_B:
            return TIER_B
        return NONE

    def relevance(self) -> int:
        """3 = can earn a bounty (Tier-A proof), 2 = findings but advisory, 1 = evidence only."""
        return {TIER_A: 3, TIER_B: 2}.get(self.proof_ceiling(), 1)

    def render(self) -> str:
        """Compact multi-line prompt block (no leading tool name)."""
        lines: list[str] = []
        if self.proves:
            lines.append("  proves: " + ", ".join(self.proves))
        else:
            lines.append("  proves: nothing directly (evidence-only tool)")
        if self.evidences:
            lines.append("  records as evidence: " + ", ".join(self.evidences))
        if self.needs:
            lines.append("  needs first: " + ", ".join(self.needs))
        if self.useless_when:
            lines.append("  USELESS WHEN: " + "; ".join(self.useless_when))
        if self.cost:
            lines.append("  cost: " + self.cost)
        if self.use_for:
            lines.append("  use for: " + self.use_for)
        for note in self.notes:
            lines.append("  note: " + note)
        return "\n".join(lines)


def _c(**kwargs: Any) -> CapabilityContract:
    return CapabilityContract(**kwargs)


# ---------------------------------------------------------------------------
# The curated contracts (canonical adapter names; aliases resolve to their adapter)
# ---------------------------------------------------------------------------

CONTRACTS: dict[str, CapabilityContract] = {
    # ---- built-in Tier-1 surface / HTTP probes -----------------------------
    "http_probe": _c(
        proves=(),
        evidences=(
            "endpoint/status/title inventory",
            "robots.txt and same-host JS-chunk path mining (recon mode only)",
            "raw requests into the mission capture for http_replay",
        ),
        needs=("target_reachable",),
        useless_when=(
            "you need a finding from it: this probe emits no candidates at all, so every run ends as evidence "
            "or NO_SIGNAL no matter what the response looked like",
            "--mode auth_diff / idor_check / sqli_check / api_enum / headers are accepted and ignored: only "
            "recon adds the robots.txt + JS-chunk passes, so those tiers re-send one plain GET — use auth_fuzz, "
            "autorize_engine or sqlmap, which can certify",
            "the asset already has a full recon pass recorded (same mode + same target is a DUPLICATE_TRY)",
            "you are hunting a blind server-side sink (no response shows the effect) — use oast_daemon",
        ),
        cost="1-5 requests, ~2-30 s",
        use_for="cheap surface widening whose output (endpoints, params) feeds the tools that can certify",
    ),
    "surface_intel": _c(
        proves=("http_auth_bypass_diff@" + TIER_A, "exposed_port_or_service@" + TIER_B),
        evidences=("CT-log hostnames", "origin IP behind CDN", "BaaS/config endpoints and the keys in them"),
        needs=("target_reachable", "egress_allowed"),
        useless_when=(
            "the scope is one host with no sub-domain wildcard (CT logs return the same asset)",
            "you need demonstrable impact while staying on --mode ct_logs / origin_exposure / subdomain_sweep: "
            "those emit only the Tier-B exposure finding, which is frequently out of bounty scope",
            "a prior sweep of the same root domain already yielded no new names (re-running is a no-op)",
        ),
        cost="10-200 lookups, ~10-60 s",
        use_for="widening scope and finding the real origin; --mode baas_mining is the Tier-A path here — it "
                "extracts client keys from the bundle and proves a BaaS REST data plane readable unauthenticated",
    ),
    "side_door_probe": _c(
        proves=("exposed_port_or_service@" + TIER_B,),
        evidences=("helpdesk/wiki/admin/support portals", "open registration endpoints"),
        needs=("target_reachable",),
        useless_when=(
            "the primary app is already mapped and two prior sweeps found no auxiliary portal",
            "the program's reward grid pays only for impact on the core product",
        ),
        cost="30-120 requests, ~15-60 s",
        use_for="the unauthenticated side door (support desk, staging, open signup) that is usually weaker than the main app",
    ),
    "api_exhaustion": _c(
        proves=("account_posture_exposure@" + TIER_B, "exposed_port_or_service@" + TIER_B),
        evidences=("missing/absurd rate limits", "unbounded pagination or export"),
        needs=("target_reachable", "waf_clear"),
        useless_when=(
            "the program prohibits DoS / automated load testing",
            "there is no quota or per-tenant limit to measure (nothing to exhaust)",
            "you cannot show a measurable cost delta (the verifier will not accept an assumed impact)",
        ),
        cost="one spaced request per step until a limit or budget cap trips; the request count is yours to cap",
        notes=("default --mode exhaustion is the only mode that emits account_posture_exposure (the measured "
               "limit-absence finding); the other modes are surface_intel's and emit exposure only",),
    ),
    "deep_profiler": _c(
        proves=("cve_kev_match@" + TIER_B,),
        evidences=("stack + component/version fingerprint nodes", "response headers, JS stack hints"),
        needs=("target_reachable",),
        useless_when=(
            "versions are stripped from banners/JS (no PackageVersion node -> no candidate can be built)",
            "the program pays only for demonstrable business impact (a version match alone is often not reward-qualifying)",
            "the stack was already fingerprinted and nothing new was discovered since",
        ),
        cost="5-25 requests, ~10-40 s",
        use_for="deciding which CVE/tech-specific tools are worth running at all",
    ),
    # ---- authentication / authorization / business logic -------------------
    "auth_fuzz": _c(
        proves=(
            "bola_cross_identity_diff@" + TIER_A,
            "mass_assignment_readback@" + TIER_A,
            "logic_abuse_readback@" + TIER_A,
        ),
        evidences=("bootstrap auth status", "per-endpoint status matrix"),
        needs=("target_reachable", "session_identity", "second_identity"),
        useless_when=(
            "bootstrap just returned AUTH_WALL with requests>0 (credentials/scheme problem, not a bug — fix auth first)",
            "only one identity exists: cross-identity and role-delta modes cannot certify and return NO_SIGNAL",
            "for logic_abuse the escalation field/value is unknown — the read-back then proves nothing",
        ),
        cost="20-300 requests, ~30-180 s",
        use_for="the highest-value web layer on bounty programs: BOLA, mass assignment, tier/subscription escalation",
        notes=(
            "accepted flags only: --auth-header (with --user-id when the API keys the object by user id), "
            "--endpoints, --state-file, and for logic_abuse --escalation-field/--escalation-value plus "
            "--escalation-value; anything else is stripped by the adapter and the decided intent is lost",
        ),
    ),
    "autorize_engine": _c(
        proves=(
            "bola_cross_identity_diff@" + TIER_A,
            "mass_assignment_readback@" + TIER_A,
            "http_auth_bypass_diff@" + TIER_A,
        ),
        evidences=("per-template ALLOW/DENY matrix per variant", "evidence tokens (canary, data_match, state_change)"),
        needs=("target_reachable", "session_identity", "second_identity", "captured_identity_labels",
                "write_consent"),
        useless_when=(
            "the capture holds only one identity label (no baseline/attacker pair -> nothing to diff)",
            "no --templates-file and no captured traffic for the target (the matrix iterates an empty list)",
            "write-verb variants are silently absent because write consent is off (scope allow_intrusive + program writes "
            "+ mission writes): the runner supplies --allow-write, the caller cannot force it",
            "a variant classified outside BOLA/BFLA/MA/MISSING_AUTH emits `autorize_diff`, which the "
            "deterministic verifier cannot certify — read the matrix output yourself instead of expecting a finding",
        ),
        cost="bounded by --max-requests/--budget-s/--rps; dozens of replays per template",
        use_for="systematic vertical/horizontal privilege checks across many captured endpoints at once",
        notes=(
            "identities are addressed by capture labels (--account-label default account_a, --b-label account_b); "
            "--canary-value with a known A-only canary is what turns an ALLOW into hard cross-account proof",
        ),
    ),
    "http_replay": _c(
        proves=(),
        evidences=("exact raw request/response of a reproduced PoC", "byte-level diffs between variants"),
        needs=("mission_capture_nonempty", "target_reachable"),
        useless_when=(
            "the mission manifest is empty (there is no raw request to replay — it exits with nothing to do)",
            "you need certification: replay output is evidence for the report and for the next tool, not a verifier branch",
            "the same command hash already ran this mission (the runner reports DUPLICATE_TRY)",
        ),
        cost="one attempt per call, seconds",
        use_for="the cheapest way to turn a suspected finding into an auditable, quotable request/response pair",
        notes=("takes --manifest plus the mission context the runner supplies, and nothing else: it replays "
               "what the mission capture already holds, so it has no URL, method or body arguments of its own",),
    ),
    "poc_sandbox_exec": _c(
        proves=(),
        evidences=("output of a PoC script executed against the live target inside the sandbox"),
        needs=("mission_capture_nonempty", "target_reachable"),
        useless_when=(
            "the manifest holds no PoC script (the tool executes code, it does not write it)",
            "the script needs network egress or tooling the sandbox does not provide",
            "you expect a certified finding from it alone — file_read_sha256 is certifiable but no tool emits it yet",
        ),
        cost="one attempt per call; script-dependent",
        use_for="running a recovered public PoC against the live target without polluting the host",
        notes=("takes --manifest plus the mission context the runner supplies; the manifest must already name "
               "the script to execute — it is an executor, not a code generator",),
    ),
    # ---- race / concurrency -------------------------------------------------
    "race_engine": _c(
        proves=("race_state_diff@" + TIER_A,),
        evidences=("per-stream status codes", "burst timing profile", "idempotency probe result"),
        needs=("target_reachable", "state_changing_endpoint", "write_consent", "waf_clear"),
        useless_when=(
            "no --read-path state oracle was given (or the endpoint's effect is not readable): the verifier "
            "requires a before/after read-back, so even a real race yields no candidate",
            "the endpoint honours Idempotency-Key (run --probe-idempotency once first — a supported key means "
            "the server already closes this door)",
            "the target rate-limits bursts: --kill-error-rate firing or 429s in the summary is a WAF fact, not a race",
            "the burst would be a read (GET) — there is nothing to race — or write consent is off, in which case the "
            "state-changing verb is never sent and the run is a pointless NO_SIGNAL",
            "the same endpoint+burst already returned NO_SIGNAL twice — change endpoint or parameter, not the retry count",
        ),
        cost="--n streams in one RTT plus read-backs, capped by --max-requests/--budget-s",
        use_for="TOCTOU on coupons/wallets/gift-cards/invites/2FA codes — the classic high-payout logic bug",
        notes=(
            "--mode run (then status/recheck), --protocol auto|h2|h1, --endpoints + --data for an explicit burst, "
            "--read-path + --read-field for the one-shot counter; state-changing verbs need write consent "
            "(runner-appended --allow-write), see the write_consent precondition",
        ),
    ),
    "jwt_tool": _c(
        proves=(),
        evidences=("decoded claims + alg/kid/jku/x5u audit", "forged test tokens (alg:none, HMAC wordlist)"),
        needs=("jwt_in_hand",),
        useless_when=(
            "no token exists in the session vault or capture (usage error, zero information)",
            "you expect this tool alone to produce a finding — its jwt_* candidate types are NOT certifiable "
            "by the deterministic verifier today, so the proof must come from the differential tools",
        ),
        cost="config audit ~5 requests; HMAC wordlist = hundreds of requests, budget it explicitly",
        use_for="turning a token into an exploitable lead, then proving it with auth_fuzz/http_replay "
        "(send the forged token and diff the response)",
    ),
    # ---- blind injection / OAST --------------------------------------------
    "oast_daemon": _c(
        proves=("oob_callback_confirmed@" + TIER_A,),
        evidences=("canary registry", "raw interaction records (DNS/HTTP) with full request"),
        needs=("oast_listener_live", "egress_allowed", "injection_surface_known", "session_identity"),
        useless_when=(
            "signals show listener_live=false or payload_incomplete=true — no canary was minted, so no callback is possible by construction",
            "the suspected sink is synchronous (the response already shows the effect): a callback proves nothing new",
            "the target has no outbound egress (locked-down k8s namespace, no DNS) — the callback cannot arrive even if the sink is real",
            "you have no concrete parameter + payload class to plant; 'poll everything' just burns the handshake/poll window",
            "the correlation run is planned under a different hypothesis than the mint — the verifier rejects "
            "the callback as OOB_HYPOTHESIS_MISMATCH, so poll under the same hypothesis you minted with",
            "the canary was minted by another mission id (a restarted/re-branded mission): the tag check cannot "
            "recompute provenance, so a real callback still certifies as nothing",
            "you only need to *report* a blind SSRF: pair the callback with http_replay to reproduce the triggering request",
        ),
        cost="bounded by --budget-s / --poll-window-s / --handshake-s; one listener per mission, one request per canary plant",
        use_for="blind SSRF/RCE/command injection/XXE/SQL DNS exfil — sinks that never answer in-band",
        notes=(
            "--mode canary mints (one canary per --hypothesis-id + --payload-type, addressed by --endpoint/--param), "
            "--mode daemon keeps the listener alive, --mode poll correlates, --mode events reads the raw "
            "interactions, --mode stop terminates; --mission-id is supplied by the runner and --no-listener yields "
            "payload_incomplete=true, i.e. nothing plantable",
            "the tool never certifies: it emits oob_callback_unverified at INFO. DeterministicVerifier certifies "
            "TIER_A (as oob_callback_confirmed, severity raised off INFO) only when the callback label has the "
            "minted shape <tag>-h<hypothesis>-<payload>-<nonce>, the tag equals mission_tag(--mission-id) read "
            "back from the command the runner ran, the payload class matches the candidate, the interaction "
            "landed on that exact label (not the platform catch-all), the stored raw interaction names that "
            "same label, and the canary appears in <mission-dir>/artifacts/oast/canaries.json when it exists",
        ),
    ),
    # ---- SPA / JS -----------------------------------------------------------
    "browser_crawler": _c(
        proves=(),
        evidences=("client routes and rendered-page capture", "auth flow pages", "JS bundle URLs"),
        needs=("target_reachable",),
        useless_when=(
            "the target is a plain REST/JSON API with no client-side app (nothing to render)",
            "the same seed was crawled before and the coverage register shows no new routes",
            "you need a finding now: a crawler only widens surface",
        ),
        cost="30-300 s, dozens-100s of requests, heaviest built-in after the sub-harnesses",
        use_for="finding the endpoints the docs hide, then handing them to auth_fuzz/autorize_engine/schemathesis",
        notes=("the resource guard defers only the named heavy set (strix/shannon/hashcat/emba/john/nuclei_full) "
               "when RAM is orange — a browser run is not in that set, so plan its memory yourself",),
    ),
    "js_reverse": _c(
        proves=(),
        evidences=("recovered source maps", "hardcoded endpoints/parameters/secrets", "client-side authz checks"),
        needs=("target_reachable",),
        useless_when=(
            "no sourcemap or obfuscation-resistant bundle was found (browsers_crawler bundle list empty)",
            "you expect certification: recovered material is a lead for gitleaks/auth_fuzz/http_replay",
        ),
        cost="10-60 s, downloads bundles",
        use_for="mined API surface and hidden admin/preview routes that no scanner guesses",
    ),
    # ---- schema fuzzing -----------------------------------------------------
    "schemathesis": _c(
        proves=(),
        evidences=("property-based failure traces per operation", "schema/type violations"),
        needs=("openapi_spec", "session_identity", "waf_clear"),
        useless_when=(
            "no OpenAPI/Swagger/GraphQL schema was discovered (it has nothing to generate from)",
            "--rate-limit is unset against a rate-limiting WAF (it will be throttled and report noise)",
            "the spec is huge and the budget is short — scope it with --operation-regex first",
            "you expect a certified finding: api_schema_error candidates are not certifiable by the verifier today",
        ),
        cost="hundreds-thousands of requests; set --rate-limit and --budget-s explicitly",
        use_for="deep parameter/type/500 hunting on API operations, feeding real bugs into the differential tools",
    ),
    # ---- injection ----------------------------------------------------------
    "sqlmap": _c(
        proves=("sqli_data_read@" + TIER_A,),
        evidences=("injection point confirmation traces"),
        needs=("injection_surface_known", "target_reachable", "waf_clear", "session_identity"),
        useless_when=(
            "the concrete parameter + value is unknown (sqlmap needs -p and/or --data; there is no --param flag)",
            "the target 429s on volume — sqlmap is the noisiest tool in the toolbox",
            "the same parameter already returned 'not injectable' twice",
        ),
        cost="50-1000+ requests, 1-10 min per parameter",
        use_for="turning one suspicious parameter into read-back data proof (--technique / --sql-query, read-only)",
        notes=("the verifier needs the injection point plus a DBMS banner (or an extracted marker) in the evidence: "
               "an 'injectable but no banner' run produces a candidate that is rejected, so re-run with "
               "--banner/--technique E before spending another iteration",),
    ),
    # ---- knowledge-based scanners (Tier-B advisory) -------------------------
    "nuclei": _c(
        proves=("cve_kev_match@" + TIER_B,),
        evidences=("matched template + extracted matcher output"),
        needs=("target_reachable", "waf_clear"),
        useless_when=(
            "no stack fingerprint exists yet — running the full template set is thousands of requests of noise; run deep_profiler first and pass matching --tags",
            "the hunt is auth/business logic (templates do not reach those)",
            "the identical tag set already matched nothing on this asset",
            "the program excludes CVE/misconfiguration reports",
        ),
        cost="100-5000 requests depending on --tags",
        use_for="cheap, high-precision known-issue verification once the stack is known (use -jsonl, never -json)",
    ),
    "httpx": _c(
        proves=(),
        evidences=("live host list", "status codes, titles, tech detect, TLS metadata"),
        needs=("target_reachable",),
        useless_when=(
            "the live-host list for this asset set is already recorded (it is a feeder, not a finding tool)",
            "you need impact or a finding: the adapter records signals and discovered hosts, never a candidate",
        ),
        cost="fast, one request per host",
        use_for="gating everything else: which of the 300 discovered names actually answer",
    ),
    "nmap": _c(
        proves=("exposed_port_or_service@" + TIER_B, "cve_kev_match@" + TIER_B),
        evidences=("port/service/version table", "NSE script output"),
        needs=("target_reachable",),
        useless_when=(
            "the asset is a URL behind a CDN — you would scan the CDN, not the origin",
            "the scope is a wildcard domain and only some IPs are in scope (risk of scanning out-of-scope assets)",
            "the budget cannot cover a port sweep (an unclamped sweep on an external host costs minutes per host)",
        ),
        cost="top-ports ~40 s/host on external bug-bounty targets (clamped); full sweep minutes-hours",
        use_for="non-web services, admin ports, and the exposed_port_or_service posture check",
    ),
    "testssl": _c(
        proves=("tls_crypto_weakness@" + TIER_B,),
        evidences=("protocol/cipher/certificate inventory"),
        needs=("target_reachable",),
        useless_when=(
            "TLS/cipher findings are out of scope for the program (the most common reason to skip)",
            "the endpoint is a managed load balancer/CDN whose posture you cannot change",
            "the same endpoint was already audited and nothing about the certificate changed",
        ),
        cost="30-180 s per endpoint",
    ),
    "netexec": _c(
        proves=("http_auth_bypass_diff@" + TIER_A, "exposed_port_or_service@" + TIER_B),
        evidences=("SMB/WinRM/LDAP/MSSQL access posture"),
        needs=("lan_scope_authorized", "target_reachable"),
        useless_when=("there is no SMB/WinRM/LDAP surface exposed (internet web app) or the scope is URL-only",),
        cost="10-60 s per host",
        notes=("a (Pwn3d!)/READ-WRITE-ADMIN hit is certified Tier-A (verified_access=True); the title of that "
               "candidate is SMB-worded even when the protocol was LDAP or MSSQL, so quote the protocol from the "
               "command, not from the title",
               "arguments go verbatim to netexec: `smb --shares` is a real module flag, `smb --signing` is not, so a "
               "call that passes --signing ends in a usage error and yields nothing",),
    ),
    "db_client": _c(
        proves=("db_direct_access@" + TIER_A,),
        evidences=("query output from a directly reachable database"),
        needs=("target_reachable",),
        useless_when=(
            "no database port is exposed on the target (check nmap/deep_profiler first — this is the usual answer)",
            "no credentials were recovered from config/source/secret mining",
        ),
        cost="1-10 s per probe",
        use_for="proving an exposed DB is actually readable, which is the difference between a note and a finding",
        notes=("arguments go verbatim to the resolved client binary: there is no --check-banner or --attempt flag "
               "here, pass real client arguments (host/port/user/query) or the process exits with a usage error",),
    ),
    # ---- static / white-box -------------------------------------------------
    "semgrep": _c(
        proves=("secret_or_sast_match@" + TIER_B,),
        evidences=("file:line rule matches"),
        needs=("local_source",),
        useless_when=("there is no authorized local source tree (an empty scan looks identical to a clean one)",),
        cost="10-120 s",
        notes=("the adapter reads JSON: ask for machine output (--json) or the run parses as zero findings and "
               "looks like a clean tree",),
    ),
    "gitleaks": _c(
        proves=("secret_or_sast_match@" + TIER_B,),
        evidences=("secret matches with file:line and redacted value"),
        needs=("local_source",),
        useless_when=(
            "no repository/bundle/source-map checkout exists on disk",
            "the recovered JS was already swept once with the same rule set",
        ),
        cost="5-60 s",
        use_for="mined sourcemaps and JS bundles — the highest-yield place to find live credentials",
        notes=("ask for machine output (--format json, plus --no-banner): the adapter parses JSON only and a "
               "text run yields zero candidates",),
    ),
    "trivy": _c(
        proves=("cve_kev_match@" + TIER_B,),
        evidences=("dependency/SBOM CVE matches"),
        needs=("local_source",),
        useless_when=("you have a lockfile-free remote target: trivy needs a filesystem or image to scan",),
        cost="20-120 s",
        notes=("emit JSON (--format json): only advisory rows carrying a CVE-shaped id become candidates, so a "
               "GHSA-only or ecosystem-only report certifies nothing",),
    ),
    "whitebox_audit": _c(
        proves=("secret_or_sast_match@" + TIER_B,),
        evidences=("deduplicated file:line sink candidates (Vulnhuntr + Semgrep)", "advisory leads"),
        needs=("local_source",),
        useless_when=(
            "no source or recovered source maps exist",
            "the only result you have is a Vulnhuntr callgraph sink: whitebox_callgraph_sink has no verifier "
            "branch today, so it is input for shannon or http_replay, not a finding",
        ),
        cost="1-5 min on a medium repo",
    ),
    # ---- secondary autonomous harnesses ------------------------------------
    "strixctl": _c(
        proves=("strix_poc_validated@" + TIER_A,),
        evidences=("agent run artifacts referenced by strix_run_id"),
        needs=("docker_available", "ram_headroom", "egress_allowed", "target_reachable"),
        useless_when=(
            "there is no concrete lead to hand it (it burns 20-40 min wandering instead of proving your finding)",
            "RAM is below the gate (the runner fast-skips with DEFERRED_RAM)",
            "the image is missing and egress is blocked (INTEGRATION_UNAVAILABLE)",
            "the same lead is already running — start is idempotent and a second start reports already_running",
        ),
        cost="10-40+ min, container, dozens-100s of requests",
        use_for="multi-step verification of a promising lead (chain 4-6 requests, chained primitives)",
        notes=("lifecycle is start -> status -> collect -> stop; only `collect` turns the run into candidates",),
    ),
    "shannon": _c(
        proves=("shannon_exploit_verified@" + TIER_A,),
        evidences=("sink-to-source analysis notes", "partial sink leads"),
        needs=("local_source", "docker_available", "ram_headroom", "target_reachable"),
        useless_when=(
            "no local repo/source maps exist (it is white-box: without source it has nothing to analyze)",
            "RAM/Docker gate is closed",
            "the lead is purely business-logic with no code-level sink to chase",
        ),
        cost="10-45+ min, container + Temporal",
        use_for="proving injection/XSS/auth/authz/SSRF from sink to live request when source is available",
        notes=("controller lifecycle: start --repo-path <dir> -> status -> collect -> stop",),
    ),
    "hexstrike_ai": _c(
        proves=(),
        evidences=("tool output from the loopback HexStrike bridge"),
        needs=("binary_present", "target_reachable"),
        useless_when=(
            "the bridge does not answer `health` (every invoke then ends as INTEGRATION_UNAVAILABLE)",
            "the work is a single cheap HTTP diff — the bridge adds a service hop for nothing",
            "you expect a certified finding: bridge output is evidence, there is no verifier branch for it",
        ),
        cost="seconds-minutes per invoked tool; keep the idle auto-shutdown in mind",
        use_for="orchestrating the classic CLI tool family through one loopback MCP bridge",
        notes=("argv is a subcommand (health|list-tools|invoke|stop), not scanner flags; the adapter is not "
               "RAM-gated and has no container dependency, so the resource guard will not defer it",),
    ),
    # ---- wireless / social / AI-target -------------------------------------
    "wifite2": _c(
        proves=("wifi_lease_connectivity@" + TIER_A, "account_posture_exposure@" + TIER_B),
        evidences=("capture/lease attempts", "weak wireless configuration posture"),
        needs=("lan_scope_authorized",),
        useless_when=("the target is a remote web/API asset — there is no radio interface in scope",),
        cost="minutes and intrusive",
        notes=("arguments go verbatim to wifite; the seeded --passive-audit is not a wifite flag, so unless real wifite "
               "arguments (interface/channel selection) are supplied the run exits with a usage error and proves nothing",),
    ),
    "dns_email_audit": _c(
        proves=(),
        evidences=("MX/SPF/DMARC posture", "employee identifiers for social/AToT hunts"),
        needs=("egress_allowed",),
        useless_when=(
            "today: every invocation exits with a usage error, because the launcher has no implementation module "
            "behind it yet — the posture gaps it would report are coded in the adapter but unreachable",
            "the program does not pay for posture/email-config findings",
            "no user identifiers are needed (no account-takeover or reset-flow hunt)",
        ),
        cost="seconds-minutes, no target load",
        notes=("this also covers the local_browser_audit / theharvester / sherlock / breach_check aliases, and it "
               "accepts a --check value of any name without reading it — the argv goes to a launcher with no module "
               "behind it",),
    ),
}


#: Fallback for curated-but-undocumented adapters.
_UNCURATED = _c(
    notes=(
        "capability contract not curated yet: treat its output as evidence and check the run summary "
        "for which verifier_type it emitted before spending another iteration on it",
    ),
    cost="unknown",
)

#: Fallback for auto-discovered host binaries (GenericCliAdapter).
_GENERIC = _c(
    proves=(),
    evidences=("raw stdout parsed into candidates; only cve_kev_match-style matches can be certified"),
    needs=("binary_present",),
    useless_when=(
        "the binary is not on PATH/~/.tools (the runner fast-skips with TOOL_UNAVAILABLE)",
        "you need Tier-A impact: an unparsed generic binary's output is evidence, not proof",
        "the same binary+args already ran on this target (DUPLICATE_TRY)",
    ),
    cost="unbounded unless you pass an inner budget flag",
    use_for="host capability the planner found on this machine; prefer a curated tool for the same job",
)


#: Alias spellings -> canonical adapter name.  `planner.TECHNIQUE_TIERS` names several tools by an
#: alias (`autorize`, `shannonctl`, `local_browser_audit`); without this map a contract lookup would
#: file a Tier-A tool under "unknown binary" and rank it below host noise.  Generated from the
#: adapter registry's declared `aliases`; tests/test_capability_contract.py fails if the two drift.
_ALIASES: dict[str, str] = {
    "aircrack-ng": "wifite2",
    "auth_bootstrap": "auth_fuzz",
    "authz_matrix": "autorize_engine",
    "autorize": "autorize_engine",
    "baas_mining": "surface_intel",
    "bettercap": "netexec",
    "blind_ssrf_oob": "oast_daemon",
    "bola": "auth_fuzz",
    "bola_matrix": "autorize_engine",
    "breach_check": "dns_email_audit",
    "browser": "browser_crawler",
    "bully": "wifite2",
    "callback_canary": "oast_daemon",
    "ct_logs": "surface_intel",
    "cve_profiler": "deep_profiler",
    "deep_exploit": "strixctl",
    "dns_canary": "oast_daemon",
    "dual_account_diff": "autorize_engine",
    "exhaustion": "api_exhaustion",
    "graphql_fuzz": "schemathesis",
    "h2c_race": "race_engine",
    "hashcat": "wifite2",
    "hcxdumptool": "wifite2",
    "hcxtools": "wifite2",
    "hexstrike": "hexstrike_ai",
    "hexstrike-ai": "hexstrike_ai",
    "hexstrike_mcp": "hexstrike_ai",
    "hexstrikectl": "hexstrike_ai",
    "http2_race": "race_engine",
    "idor_matrix": "autorize_engine",
    "impacket": "netexec",
    "interactsh": "oast_daemon",
    "js_analyzer": "js_reverse",
    "js_bundle_reverse": "js_reverse",
    "js_re": "js_reverse",
    "jwt": "jwt_tool",
    "jwt-tool": "jwt_tool",
    "jwt_audit": "jwt_tool",
    "ldapsearch": "db_client",
    "local_browser_audit": "dns_email_audit",
    "logic_abuse": "auth_fuzz",
    "lynis": "trivy",
    "mass_assign": "auth_fuzz",
    "mysql": "db_client",
    "nmcli": "wifite2",
    "nxc": "netexec",
    "oast": "oast_daemon",
    "oob": "oast_daemon",
    "oob_daemon": "oast_daemon",
    "openapi_fuzz": "schemathesis",
    "origin_exposure": "surface_intel",
    "osquery": "trivy",
    "playwright": "browser_crawler",
    "playwright_crawler": "browser_crawler",
    "profiler_harness": "deep_profiler",
    "pskracker": "wifite2",
    "psql": "db_client",
    "race": "race_engine",
    "race_condition": "race_engine",
    "reaver": "wifite2",
    "redis-cli": "db_client",
    "sast_callgraph": "whitebox_audit",
    "schema_fuzz": "schemathesis",
    "semgrep_vulnhuntr": "whitebox_audit",
    "shannon_orchestration": "shannon",
    "shannonctl": "shannon",
    "sherlock": "dns_email_audit",
    "side_door": "side_door_probe",
    "single_packet_race": "race_engine",
    "smbmap": "netexec",
    "sourcemap_reverse": "js_reverse",
    "spa_crawler": "browser_crawler",
    "sqlite3": "db_client",
    "st": "schemathesis",
    "stack_profiler": "deep_profiler",
    "strix": "strixctl",
    "strix_orchestration": "strixctl",
    "subdomain_sweep": "side_door_probe",
    "testssl.sh": "testssl",
    "theharvester": "dns_email_audit",
    "tier2_auth": "auth_fuzz",
    "turbo_intruder": "race_engine",
    "vulnhuntr": "whitebox_audit",
    "whitebox": "whitebox_audit",
    "whitebox_verify": "shannon",
}


def contract_for(name: str) -> CapabilityContract | None:
    """Exact canonical lookup (no alias resolution here — the catalog dedupes by adapter identity)."""
    return CONTRACTS.get(str(name or "").strip().lower())


def canonical_tool_name(name: str) -> str:
    """Canonical adapter name behind a tool spelling (identity if it is already canonical)."""
    key = str(name or "").strip().lower()
    return _ALIASES.get(key, key)


def contract_for_tool(name: str, *, auto_discovered: bool = False) -> CapabilityContract:
    """Never-None lookup so every catalog row carries an honest description.

    Alias spellings resolve to the canonical contract, so asking for `shannonctl` or `strix`
    returns the real capability ceiling of the tool instead of the unknown-binary fallback.
    """
    return CONTRACTS.get(canonical_tool_name(name)) or (_GENERIC if auto_discovered else _UNCURATED)


def proof_ceiling_of(name: str, *, auto_discovered: bool = False) -> str:
    return contract_for_tool(name, auto_discovered=auto_discovered).proof_ceiling()


def unmet_needs(contract: CapabilityContract, facts: dict[str, Any] | None) -> list[str]:
    """Preconditions *known* to be violated by the runtime facts.

    A fact that is missing/None is 'unknown', never a violation: unknown facts must not suppress a
    tool, they only make the description advisory. Only an explicit False (or a clearly falsy
    listener/payload signal) skips work.
    """
    if not facts:
        return []
    unmet: list[str] = []
    for need in contract.needs:
        if need in ("binary_present",):
            continue  # the runner already gates binaries with TOOL_UNAVAILABLE
        value = facts.get(need, None)
        if value is None:
            continue
        if value is False:
            unmet.append(need)
        elif isinstance(value, str) and value.strip().lower() in ("false", "0", "no"):
            unmet.append(need)
    return unmet


def precondition_glossary_text(only: Iterable[str] | None = None) -> str:
    """Reference block for the precondition codes. `only` restricts it to codes actually rendered."""
    codes = sorted(only) if only is not None else sorted(PRECONDITIONS)
    lines = []
    for code in codes:
        text = PRECONDITIONS.get(code)
        if text:
            lines.append(f"  - `{code}`: {text}")
    return "\n".join(lines)


def decision_rules_text() -> str:
    """The general rules that let the orchestrator prune its own option space."""
    tier_a = ", ".join(f"`{v}`" for v in sorted(CERTIFIABLE_TIER_A))
    tier_b = ", ".join(f"`{v}`" for v in sorted(CERTIFIABLE_TIER_B))
    dead = ", ".join(f"`{v}`" for v in sorted(UNCERTIFIABLE_TODAY))
    return (
        "### How to decide (read this before choosing a tool)\n"
        f"1. Only these verifier types can certify a **Tier-A** (reward-qualifying) finding today: {tier_a}.\n"
        f"2. These certify **Tier-B** (posture/advisory, often out of bounty scope): {tier_b}.\n"
        f"3. These types are emitted by tools but the deterministic verifier **cannot certify them yet**: "
        f"{dead}. Tools whose `proves` line is empty produce evidence only: they earn nothing by themselves, "
        "so use them to feed a Tier-A tool, never as the last step of a hypothesis.\n"
        "4. `needs first` lists what must already be true. The runner skips a call before spawning only for "
        "needs it has *measured* false in `Measured runtime facts` (today: the OOB listener facts) — that returns "
        "PRECONDITION_UNMET and costs no iteration. Every other unmet need surfaces only after the run, as a "
        "deterministic error kind (AUTHZ_DENIED, AUTH_WALL, INTEGRATION_UNAVAILABLE, TOOL_UNAVAILABLE, "
        "CONNECTION_ERROR, RATE_LIMITED, DEFERRED_RAM) or NO_SIGNAL with 0 requests: a fact absent from the "
        "measured list is UNKNOWN, not false, so satisfy the precondition or change the arguments rather than "
        "re-issuing identical args.\n"
        "5. `USELESS WHEN` is the anti-condition: if one of those observations is already in your context, "
        "do not spend the iteration — pick a different tool or move to the next hypothesis.\n"
        "6. Prefer the cheapest tool that can still certify: built-in probe -> host scanner -> secondary "
        "harness. strixctl and shannon cost 10-45 min each and must be handed a concrete lead from an earlier "
        "step; deploying them on an unexplored target is the single most common budget loss (hexstrike_ai is a "
        "cheaper per-call bridge, but still buys nothing without a lead).\n"
        "7. Evidence-only tools (http_probe, browser_crawler, js_reverse, http_replay, poc_sandbox_exec, httpx, "
        "schemathesis, jwt_tool) are how a hypothesis becomes *provable* — re-run them only when new surface "
        "(new routes, params, tokens, bundles) appeared since the last run, and never as the last step of a "
        "hypothesis.\n"
    )


def runtime_facts_hints() -> Iterable[str]:
    return tuple(PRECONDITIONS)


def render_runtime_facts(facts: dict[str, Any]) -> str:
    if not facts:
        return ""
    lines = ["### Mission facts relevant to tool preconditions"]
    for key in sorted(facts):
        value = facts[key]
        if value is None:
            continue
        marker = "OK" if value else "UNMET"
        gloss = PRECONDITIONS.get(key, "")
        lines.append(f"  - `{key}`: {value} [{marker}]{' — ' + gloss if gloss else ''}")
    return "\n".join(lines) if len(lines) > 1 else ""
