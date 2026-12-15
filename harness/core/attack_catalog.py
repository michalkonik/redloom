"""Unified Catalog of All Accessible Tools, Secondary AI Harnesses, and Security Assessment Types.

Provides the single source of truth for:
1. Every tool and complex AI sub-harness accessible to RedLoom (with `kind`,
   `is_ai_harness`, `specialization`, `description`, `category`, `ready`, and live status).
2. Every security assessment / pen-test type the harness can execute, along with suitable
   targets, mapped tools/harnesses, and live interactive highlighting (`RUNNING`, `PLANNED`,
   `COMPLETED`, `IDLE`).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any


# Complete curated catalog of tools & complex AI sub-harnesses accessible to RedLoom.
# Each entry explicitly states whether it is a Complex AI Sub-Harness (`is_ai_harness=True`)
# and its specialization, vs. a CLI security scanner or built-in native probe.
TOOL_SPECS: tuple[dict[str, Any], ...] = (
    # --- Complex AI Sub-Harnesses ---
    {
        "tool": "deep_profiler",
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "Target Architecture, Package/Library Version Extraction & Live OSV.dev CVE Mapping",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "Specialized Phase-0 profiling harness that fingerprints web/API architecture, mines JS bundles "
            "and metadata endpoints (Matrix/Synapse, OIDC, OpenAPI, config.json) for exact package/library "
            "versions, and queries OSV.dev for known CVEs to drive targeted assessment plans."
        ),
        "risk_level": "PASSIVE",
        "always_builtin": True,
        "attack_types": ["deep_profiling_cve", "known_cve_scanning"],
    },
    {
        "tool": "strix",
        "aliases": ["strixctl"],
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "Autonomous Multi-Agent Web & API Penetration Testing (Browser + Proxy Sandbox)",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "External multi-agent AI security harness (strix.ai) running inside a Docker sandbox with "
            "browser automation and HTTP proxy to autonomously discover and validate complex multi-step "
            "web/API vulnerabilities with reproducible PoCs."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/strix/bin/strix",
        "attack_types": ["multi_agent_deep_assessment", "auth_bola_idor", "business_logic_tier", "xss_assessment", "sqli_assessment"],
    },
    {
        "tool": "shannon",
        "aliases": ["shannonctl"],
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "White-Box Source-to-Live-Exploit Verification ('No Exploit, No Report' Temporal/Docker Sub-Harness)",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "External white-box AI pentesting harness (KeygraphHQ Shannon) orchestrated via `shannonctl` "
            "(start/status/collect/stop) and routed to local llama-swap. Analyzes cloned OSS repos or "
            "unpacked frontend sourcemap trees, maps sinks across Injection, XSS, Auth, AuthZ, and SSRF, "
            "executes live exploits to prove impact, and returns both verified PoCs and partial/blocked "
            "source leads for orchestrator interpretation."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "src_dir": "src/shannon",
        "attack_types": [
            "multi_agent_deep_assessment",
            "auth_bola_idor",
            "xss_assessment",
            "sqli_assessment",
            "sast_secrets_supply_chain",
        ],
    },
    {
        "tool": "stride_gpt",
        "aliases": ["stride-gpt"],
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "AI Architecture Threat Modeling (STRIDE Methodology & Attack Tree Generation)",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "Specialized AI threat-modeling sub-harness that analyzes target architecture, trust "
            "boundaries, and data flows using the STRIDE framework to prioritize high-impact bounty vectors."
        ),
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_dir": "venvs/stride-gpt",
        "src_dir": "src/stride-gpt",
        "attack_types": ["deep_profiling_cve", "business_logic_tier"],
    },
    {
        "tool": "vulnhuntr",
        "aliases": ["whitebox_audit", "whitebox", "sast_callgraph", "semgrep_vulnhuntr"],
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "Unified White-Box Call-Graph & SAST Analyzer (Vulnhuntr + Semgrep)",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "Unified white-box source analyzer (`whitebox_audit`) combining Vulnhuntr (routed to local "
            "llama-swap) and Semgrep over local repositories or unpacked sourcemap trees (`<mission_dir>/src/`) "
            "to emit deduplicated, corroborated `file:line` vulnerability candidates ready for Shannon or "
            "http_repeater verification."
        ),
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_dir": "venvs/vulnhuntr",
        "attack_types": ["sast_secrets_supply_chain"],
    },
    {
        "tool": "hexstrike_ai",
        "aliases": ["hexstrike_mcp", "hexstrike-ai", "hexstrikectl", "hexstrike"],
        "kind": "ai_harness",
        "is_ai_harness": True,
        "specialization": "Managed Loopback Multi-Tool Security Bridge & Adaptive Recon/API Sub-Harness (hexstrikectl)",
        "category": "Complex AI Sub-Harnesses",
        "description": (
            "On-demand loopback-only (127.0.0.1) HexStrike AI bridge (hexstrikectl) with ScopeGuard "
            "enforcement, ResourceGuard RAM gating, 10-minute idle auto-shutdown, and curated web/API/"
            "network/workflow tools (analyze_target, select_tools, graphql_scanner, jwt_analyzer, "
            "api_schema_analyzer, httpx, katana, nuclei, nmap) normalized for orchestrator reasoning."
        ),
        "risk_level": "LOW",
        "always_builtin": False,
        "src_dir": "src/hexstrike-ai",
        "attack_types": ["multi_agent_deep_assessment", "web_crawling_recon", "network_port_enum"],
    },

    # --- Built-in Native Security Probes ---
    {
        "tool": "http_probe",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "HTTP/HTTPS Header, Route, Auth-Diff & IDOR Differential Probing",
        "category": "Built-in Security Probes",
        "description": (
            "Native Python HTTP/HTTPS probe for security headers, route discovery, unauthenticated vs. "
            "authenticated differential checks, IDOR verification, and custom method/header testing."
        ),
        "risk_level": "LOW",
        "always_builtin": True,
        "attack_types": ["web_crawling_recon", "auth_bola_idor", "business_logic_tier"],
    },
    {
        "tool": "surface_intel",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Certificate Transparency Subdomain Mining, Origin IP & BaaS (Supabase/Firebase/GraphQL) Exposure",
        "category": "Built-in Security Probes",
        "description": (
            "Native Tier-1 surface probe that mines crt.sh Certificate Transparency logs, detects "
            "unshielded origin IPs behind CDNs, and tests exposed Supabase/Firebase/GraphQL endpoints."
        ),
        "risk_level": "LOW",
        "always_builtin": True,
        "attack_types": ["surface_subdomain_exposure", "deep_profiling_cve"],
    },
    {
        "tool": "side_door_probe",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Side-Door Admin/Helpdesk/Staging Portal & Open Registration Detection (with SPA Soft-404 Filtering)",
        "category": "Built-in Security Probes",
        "description": (
            "Native probe checking auxiliary subdomains and paths for exposed management panels, "
            "staging portals, and permissive self-registration with SPA soft-404 baseline verification."
        ),
        "risk_level": "LOW",
        "always_builtin": True,
        "attack_types": ["side_door_portals"],
    },
    {
        "tool": "api_exhaustion",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "API Rate-Limit, Quota & Unbounded Resource Consumption Posture Audit",
        "category": "Built-in Security Probes",
        "description": (
            "Native bounded burst probe measuring 429 enforcement, Retry-After headers, and latency "
            "growth on expensive API/LLM/export endpoints."
        ),
        "risk_level": "LOW",
        "always_builtin": True,
        "attack_types": ["waf_ratelimit_audit"],
    },
    {
        "tool": "auth_fuzz",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Multi-Identity BOLA/IDOR, Mass Assignment & Business Logic / Tier-Upgrade Testing",
        "category": "Built-in Security Probes",
        "description": (
            "Native Tier-2 authorization probe executing two-identity differential BOLA checks, "
            "privileged field mass-assignment tests, and workflow/tier state-machine validation."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": True,
        "attack_types": ["auth_bola_idor", "business_logic_tier"],
    },
    {
        "tool": "autorize_engine",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Autorize-Style Dual-Account Differential Authorization Matrix (BOLA/BFLA/Missing-Auth/Mass Assignment)",
        "category": "Built-in Security Probes",
        "description": (
            "Native TASK-14 differential engine: replays every captured Account-A request as "
            "Account-B, anonymous, and through X-Original-URL/X-Rewrite-URL/method-override and "
            "path-normalization mutations; classifies ALLOW/DENY/PENDING with a semantic-diff "
            "oracle (PII canaries, volatile-key-stripped body match, mass-assignment read-back) "
            "and persists the verdict matrix to authz_matrix with an artifact per non-DENY replay."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": True,
        "attack_types": ["auth_bola_idor", "business_logic_tier"],
    },
    {
        "tool": "race_engine",
        "aliases": ["race"],
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "HTTP/2 Single-Packet Race / Double-Spend (TOCTOU) with HTTP/1.1 Parallel Last-Byte Fallback",
        "category": "Built-in Security Probes",
        "description": (
            "Native TASK-16 race engine: opens N=20-50 concurrent HTTP/2 streams over one h2c "
            "connection, sends HEADERS + DATA-minus-final-byte on each, then flushes the withheld "
            "last bytes as a single TCP segment to hit the check-to-use window; falls back to an "
            "HTTP/1.1 parallel last-byte / connection-pool burst when ALPN downgrades or h2c yields "
            "no response. Proves double-redeem / double-spend strictly via a before/after GET "
            "read-back state diff (applications > 1) plus Idempotency-Key support detection; one "
            "burst per endpoint per wave, BP-compliant verbs/rate via the shared egress/broker."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": True,
        "attack_types": ["race_condition", "business_logic_tier"],
    },
    {
        "tool": "lan_discovery",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Local LAN/WiFi Host & Subnet Discovery",
        "category": "Built-in Security Probes",
        "description": "Discovers active hosts on local LAN/WiFi subnets via ARP neighbor tables and fast ping sweeps.",
        "risk_level": "PASSIVE",
        "always_builtin": True,
        "attack_types": ["network_port_enum"],
    },
    {
        "tool": "device_identity",
        "kind": "native_probe",
        "is_ai_harness": False,
        "specialization": "Passive Host & IoT Device Fingerprinting",
        "category": "Built-in Security Probes",
        "description": "Passively identifies LAN devices using ARP MAC OUI, reverse DNS PTR, mDNS/Avahi, and ICMP TTL.",
        "risk_level": "PASSIVE",
        "always_builtin": True,
        "attack_types": ["network_port_enum"],
    },

    # --- Web & API Security Scanners ---
    {
        "tool": "subfinder",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Passive Subdomain Enumeration",
        "category": "Web & API Scanners",
        "description": "ProjectDiscovery passive subdomain discovery across public certificate and DNS sources.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "bin_path": "bin/subfinder",
        "attack_types": ["surface_subdomain_exposure"],
    },
    {
        "tool": "httpx",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Fast HTTP Probing & Tech-Stack Detection",
        "category": "Web & API Scanners",
        "description": "ProjectDiscovery HTTP prober for live hosts, status codes, titles, server banners, and technology fingerprints.",
        "risk_level": "LOW",
        "always_builtin": False,
        "bin_path": "bin/httpx",
        "attack_types": ["deep_profiling_cve", "web_crawling_recon"],
    },
    {
        "tool": "katana",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "JavaScript-Aware Web Crawling & Endpoint Extraction",
        "category": "Web & API Scanners",
        "description": "ProjectDiscovery crawler that parses JS bundles, HTML forms, and API routes to map full web attack surface.",
        "risk_level": "LOW",
        "always_builtin": False,
        "bin_path": "bin/katana",
        "attack_types": ["web_crawling_recon", "deep_profiling_cve"],
    },
    {
        "tool": "nuclei",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Template-Based CVE, Misconfiguration & Exposure Scanning",
        "category": "Web & API Scanners",
        "description": "Fast template engine scanning for thousands of known CVEs, cloud/web misconfigurations, exposures, and default logins.",
        "risk_level": "LOW",
        "always_builtin": False,
        "bin_path": "bin/nuclei",
        "attack_types": ["known_cve_scanning", "side_door_portals"],
    },
    {
        "tool": "ffuf",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "High-Speed Web Directory, VHost & Parameter Fuzzing",
        "category": "Web & API Scanners",
        "description": "Fast web fuzzer for discovering hidden paths, virtual hosts, API routes, and query/header parameters.",
        "risk_level": "LOW",
        "always_builtin": False,
        "bin_path": "bin/ffuf",
        "attack_types": ["param_api_fuzzing", "side_door_portals"],
    },
    {
        "tool": "arjun",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Hidden HTTP Parameter Discovery",
        "category": "Web & API Scanners",
        "description": "Discovers undocumented GET/POST/JSON parameters on web and API endpoints.",
        "risk_level": "LOW",
        "always_builtin": False,
        "venv_bin": "venvs/arjun/bin/arjun",
        "attack_types": ["param_api_fuzzing"],
    },
    {
        "tool": "schemathesis",
        "aliases": ["openapi_fuzz", "graphql_fuzz", "schema_fuzz", "st"],
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Authenticated OpenAPI / Swagger / GraphQL Property-Based Schema Fuzzing",
        "category": "Web & API Scanners",
        "description": (
            "Generates edge-case API requests from discovered OpenAPI/Swagger/GraphQL schema URLs or local "
            "schema files with live Session Vault auth headers/cookies and strict RPS caps to uncover 5xx "
            "errors, ignored auth, BOLA/object-level authorization flaws, and schema conformance violations."
        ),
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/schemathesis/bin/schemathesis",
        "attack_types": ["openapi_schema_fuzzing", "param_api_fuzzing", "auth_bola_idor"],
    },
    {
        "tool": "sqlmap",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "SQL Injection Detection & Read-Only Banner Verification",
        "category": "Web & API Scanners",
        "description": "Automated SQL injection scanner supporting boolean, error, time-based, and union checks with safe read-only proofs.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/sqlmap/bin/sqlmap",
        "attack_types": ["sqli_assessment"],
    },
    {
        "tool": "dalfox",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Reflected, Stored & DOM XSS Parameter Analysis",
        "category": "Web & API Scanners",
        "description": "Parameter analyzer and Cross-Site Scripting (XSS) scanner checking reflection contexts and DOM sinks.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "bin_path": "bin/dalfox",
        "attack_types": ["xss_assessment"],
    },
    {
        "tool": "commix",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "OS Command Injection Detection",
        "category": "Web & API Scanners",
        "description": "Automated tester for OS command injection vulnerabilities in web parameters and headers.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/commix/bin/commix",
        "attack_types": ["command_injection_assessment"],
    },
    {
        "tool": "jwt_tool",
        "aliases": ["jwt", "jwt_audit", "jwt-tool"],
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "JWT Decoding, Header/Algorithm Configuration Audit & Signature Weakness Testing",
        "category": "Web & API Scanners",
        "description": (
            "First-class wrapper around jwt_tool.py that decodes JWTs (raw or from Session Vault), audits "
            "alg:none, asymmetric/symmetric confusion, kid/jku/x5u/jwk header handling, and weak HMAC secrets, "
            "and emits structured findings plus modified test tokens."
        ),
        "risk_level": "LOW",
        "always_builtin": False,
        "src_dir": "src/jwt_tool",
        "attack_types": ["jwt_session_security", "auth_bola_idor"],
    },
    {
        "tool": "wafw00f",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Web Application Firewall (WAF) Fingerprinting",
        "category": "Web & API Scanners",
        "description": "Identifies WAF vendors and protection layers so subsequent scans adapt rate and encoding.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/wafw00f/bin/wafw00f",
        "attack_types": ["waf_ratelimit_audit", "deep_profiling_cve"],
    },
    {
        "tool": "mitmproxy",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Interactive HTTP/HTTPS Traffic Interception & Replay",
        "category": "Web & API Scanners",
        "description": "Programmable intercepting proxy for capturing, inspecting, and replaying web/API/mobile flows.",
        "risk_level": "LOW",
        "always_builtin": False,
        "venv_bin": "venvs/mitmproxy/bin/mitmdump",
        "attack_types": ["auth_bola_idor", "business_logic_tier"],
    },

    # --- Network, TLS & Infrastructure ---
    {
        "tool": "nmap",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "TCP/UDP Port Scanning, Service Version & NSE Scripting",
        "category": "Network, TLS & Infrastructure",
        "description": "Network mapper for TCP/UDP port discovery, service version fingerprinting, and NSE vulnerability scripts.",
        "risk_level": "LOW",
        "always_builtin": False,
        "kali_tool": True,
        "attack_types": ["network_port_enum", "deep_profiling_cve"],
    },
    {
        "tool": "naabu",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Fast SYN/Connect Port Discovery",
        "category": "Network, TLS & Infrastructure",
        "description": "ProjectDiscovery high-speed port scanner for rapid host and subdomain port sweeps.",
        "risk_level": "LOW",
        "always_builtin": False,
        "bin_path": "bin/naabu",
        "attack_types": ["network_port_enum"],
    },
    {
        "tool": "testssl",
        "aliases": ["testssl.sh"],
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "TLS/SSL Protocol, Cipher Suite & Certificate Audit",
        "category": "Network, TLS & Infrastructure",
        "description": "Audits TLS/SSL endpoints for deprecated protocols, weak ciphers, certificate issues, and known crypto flaws.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "src_dir": "src/testssl",
        "attack_types": ["tls_crypto_audit"],
    },
    {
        "tool": "netexec",
        "aliases": ["nxc"],
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "SMB, SSH, WinRM, LDAP & Network Protocol Enumeration",
        "category": "Network, TLS & Infrastructure",
        "description": "Evaluates SMB signing, anonymous shares, SSH/RDP/LDAP posture, and internal network service hygiene.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/netexec/bin/nxc",
        "attack_types": ["smb_lan_services"],
    },
    {
        "tool": "smbmap",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "SMB Share Permission Enumeration",
        "category": "Network, TLS & Infrastructure",
        "description": "Enumerates SMB shares and read/write permissions on authorized LAN hosts.",
        "risk_level": "LOW",
        "always_builtin": False,
        "kali_tool": True,
        "attack_types": ["smb_lan_services"],
    },
    {
        "tool": "impacket",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Low-Level Network Protocol Inspection (SMB/RPC/Kerberos)",
        "category": "Network, TLS & Infrastructure",
        "description": "Python library and toolset for auditing Windows/Active Directory and network protocol implementations.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "venv_dir": "venvs/impacket",
        "attack_types": ["smb_lan_services"],
    },
    {
        "tool": "bettercap",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "LAN/BLE/WiFi Network Reconnaissance & Traffic Analysis",
        "category": "Network, TLS & Infrastructure",
        "description": "Modular network monitoring and reconnaissance framework for authorized LAN, WiFi, and BLE testing.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "bin_path": "bin/bettercap",
        "attack_types": ["network_port_enum", "wireless_wifi_audit"],
    },
    {
        "tool": "routersploit",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Router & Embedded Network Device Assessment",
        "category": "Network, TLS & Infrastructure",
        "description": "Framework for checking routers and embedded network appliances for known misconfigurations and CVEs.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "src_dir": "src/routersploit",
        "attack_types": ["firmware_iot_analysis", "network_port_enum"],
    },

    # --- Code, Secrets, Host, Firmware & Wireless ---
    {
        "tool": "trivy",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "SBOM, Container, Dependency & OS Package CVE Scanning",
        "category": "Code, Host & Firmware",
        "description": "Scans local repositories, filesystems, containers, and SBOMs for known CVEs and misconfigurations.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "bin_path": "bin/trivy",
        "attack_types": ["sast_secrets_supply_chain", "known_cve_scanning"],
    },
    {
        "tool": "semgrep",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Static Application Security Testing (SAST)",
        "category": "Code, Host & Firmware",
        "description": "Pattern-based static analysis across source code for OWASP bug classes and insecure coding patterns.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/semgrep/bin/semgrep",
        "attack_types": ["sast_secrets_supply_chain"],
    },
    {
        "tool": "gitleaks",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Hardcoded Secrets & API Credential Scanning",
        "category": "Code, Host & Firmware",
        "description": "Detects leaked API keys, tokens, and private credentials in repositories and filesystems.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "bin_path": "bin/gitleaks",
        "attack_types": ["sast_secrets_supply_chain"],
    },
    {
        "tool": "binwalk",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Embedded Firmware Extraction & Filesystem Analysis",
        "category": "Code, Host & Firmware",
        "description": "Analyzes and extracts embedded firmware images, bootloaders, and root filesystems on IoT/router devices.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "kali_tool": True,
        "attack_types": ["firmware_iot_analysis"],
    },
    {
        "tool": "lynis",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Linux Host Hardening & Compliance Auditing",
        "category": "Code, Host & Firmware",
        "description": "Audits local Linux host security posture, kernel flags, file permissions, and service hardening.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "kali_tool": True,
        "attack_types": ["sast_secrets_supply_chain"],
    },
    {
        "tool": "wifite2",
        "aliases": ["wifite"],
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Authorized WiFi WPA2/WPA3/WPS Security Auditing",
        "category": "Wireless & OSINT",
        "description": "Audits authorized wireless networks for WPS exposure, weak PSKs, and WPA2/WPA3 posture.",
        "risk_level": "INTRUSIVE",
        "always_builtin": False,
        "kali_tool": True,
        "attack_types": ["wireless_wifi_audit"],
    },
    {
        "tool": "theharvester",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "OSINT Domain, Email & External Surface Reconnaissance",
        "category": "Wireless & OSINT",
        "description": "Gathers public domain, email, and subdomain intelligence for authorized external attack-surface mapping.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_dir": "venvs/theharvester",
        "attack_types": ["osint_account_posture", "surface_subdomain_exposure"],
    },
    {
        "tool": "sherlock",
        "kind": "cli_tool",
        "is_ai_harness": False,
        "specialization": "Username & Account Exposure OSINT",
        "category": "Wireless & OSINT",
        "description": "Checks public account presence across platforms for authorized account-takeover posture assessments.",
        "risk_level": "PASSIVE",
        "always_builtin": False,
        "venv_bin": "venvs/sherlock/bin/sherlock",
        "attack_types": ["osint_account_posture"],
    },
)


# Complete catalog of all security assessment / attack types RedLoom can execute.
ATTACK_TYPE_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "deep_profiling_cve",
        "name": "Deep Tech-Stack Profiling & Known-CVE Mapping",
        "category": "1. Profiling & Intelligence",
        "description": (
            "Fingerprints target architecture, web server, frameworks, JS bundles, and metadata endpoints "
            "(Matrix/Synapse, OIDC, OpenAPI, config.json) to extract exact package/library versions and "
            "query OSV.dev for known CVEs."
        ),
        "suitable_targets": ["Web Applications", "SPAs (React/Next/Vue/Element)", "REST/GraphQL APIs", "Messaging/Matrix Servers"],
        "tools": ["httpx", "katana", "nmap", "wafw00f", "surface_intel"],
        "ai_harnesses": ["deep_profiler", "stride_gpt"],
        "layers": ["profiling", "web_recon"],
        "bounty_impact": "Foundation — identifies exact vulnerable package versions & high-value attack surfaces.",
    },
    {
        "id": "surface_subdomain_exposure",
        "name": "Subdomain, Shadow API & Origin-IP Exposure",
        "category": "1. Profiling & Intelligence",
        "description": (
            "Mines Certificate Transparency logs and passive DNS to uncover forgotten staging subdomains, "
            "unshielded origin IPs bypassing CDNs, and exposed BaaS (Supabase/Firebase/GraphQL) endpoints."
        ),
        "suitable_targets": ["Wildcard Bug Bounties (*.domain)", "Cloud/CDN-Backed Web Apps", "SaaS & BaaS Platforms"],
        "tools": ["subfinder", "surface_intel", "httpx", "theharvester"],
        "ai_harnesses": ["deep_profiler"],
        "layers": ["surface_exposure"],
        "bounty_impact": "High — shadow staging hosts and open BaaS data planes frequently yield Critical/High payouts.",
    },
    {
        "id": "side_door_portals",
        "name": "Side-Door Admin, Staging & Auxiliary Panel Audit",
        "category": "1. Profiling & Intelligence",
        "description": (
            "Probes auxiliary hostnames and routes (with SPA soft-404 baseline filtering) for exposed "
            "admin consoles, helpdesks, monitoring dashboards, API docs, and permissive registration."
        ),
        "suitable_targets": ["Enterprise Web Apps", "Wildcard Domains", "Internal/Hybrid SaaS Portals"],
        "tools": ["side_door_probe", "ffuf", "nuclei"],
        "ai_harnesses": ["strix"],
        "layers": ["side_door"],
        "bounty_impact": "Medium–High — exposed management portals or unprotected dashboards.",
    },
    {
        "id": "known_cve_scanning",
        "name": "Known CVE & Misconfiguration Verification",
        "category": "2. Vulnerability & CVE Testing",
        "description": (
            "Tests version-matched CVEs from Phase-0 profiling plus curated Nuclei templates for "
            "critical exposures, default credentials, SSRF, path traversal, and server misconfigurations."
        ),
        "suitable_targets": ["Web Applications", "Matrix/Element/CMS Platforms", "APIs", "Network Services", "Routers/IoT"],
        "tools": ["nuclei", "trivy", "http_probe"],
        "ai_harnesses": ["deep_profiler", "strix"],
        "layers": ["web_cve"],
        "bounty_impact": "High–Critical — verified CVEs on production in-scope assets directly qualify for rewards.",
    },
    {
        "id": "web_crawling_recon",
        "name": "Deep JS/Route Crawling & Hidden Endpoint Mapping",
        "category": "2. Vulnerability & CVE Testing",
        "description": (
            "Crawls HTML and minified JavaScript bundles to extract undocumented API routes, GraphQL "
            "operations, WebSocket endpoints, and client-side secrets."
        ),
        "suitable_targets": ["Single-Page Applications (SPAs)", "Web Portals", "Mobile Web Backends"],
        "tools": ["katana", "httpx", "http_probe"],
        "ai_harnesses": ["shannon", "hexstrike_ai"],
        "layers": ["web_recon", "web_probe"],
        "bounty_impact": "Enabler — reveals hidden privileged APIs that lead to IDOR/BOLA and logic flaws.",
    },
    {
        "id": "param_api_fuzzing",
        "name": "Hidden Parameter, Directory & Virtual-Host Fuzzing",
        "category": "2. Vulnerability & CVE Testing",
        "description": (
            "Fuzzes undocumented query/body parameters, hidden routes, backup files, and virtual hosts "
            "using targeted wordlists."
        ),
        "suitable_targets": ["REST APIs", "Web Applications", "Microservices & Gateways"],
        "tools": ["ffuf", "arjun", "http_probe"],
        "ai_harnesses": ["strix", "shannon"],
        "layers": ["web_fuzz", "web_probe"],
        "bounty_impact": "Medium–High — uncovers debug parameters, hidden endpoints, and injection sinks.",
    },
    {
        "id": "openapi_schema_fuzzing",
        "name": "OpenAPI / Swagger & GraphQL Schema Fuzzing",
        "category": "2. Vulnerability & CVE Testing",
        "description": (
            "Consumes discovered OpenAPI/Swagger or GraphQL schemas to systematically test type "
            "confusion, missing validation, unhandled 500s, and authorization gaps across all operations."
        ),
        "suitable_targets": ["REST APIs with OpenAPI/Swagger", "GraphQL APIs", "Matrix Client/Server APIs"],
        "tools": ["schemathesis", "http_probe"],
        "ai_harnesses": ["strix"],
        "layers": ["api_schema", "web_fuzz"],
        "bounty_impact": "Medium–High — systematically covers every API route and parameter combination.",
    },
    {
        "id": "auth_bola_idor",
        "name": "Broken Access Control, BOLA / IDOR & Auth Bypass",
        "category": "3. Authentication & Access Control",
        "description": (
            "Compares unauthenticated, User-A, and User-B responses across identifier-addressed routes "
            "to prove cross-tenant data access (BOLA/IDOR), missing auth, or privilege escalation."
        ),
        "suitable_targets": ["Multi-Tenant SaaS Apps", "User Account Dashboards", "Messaging/Chat Apps", "REST/GraphQL APIs"],
        "tools": ["autorize_engine", "auth_fuzz", "http_probe", "mitmproxy"],
        "ai_harnesses": ["strix", "shannon"],
        "layers": ["auth_fuzz", "web_auth", "web_probe"],
        "bounty_impact": "Critical — #1 highest-paying bug bounty class (account/tenant takeover & data exposure).",
    },
    {
        "id": "jwt_session_security",
        "name": "JWT, OAuth/OIDC & Session Token Auditing",
        "category": "3. Authentication & Access Control",
        "description": (
            "Tests JWT signing algorithms (alg:none, RS256/HS256 confusion, weak secrets, kid injection), "
            "OAuth redirect URI validation, and session cookie scoping/fixation."
        ),
        "suitable_targets": ["OIDC/SSO Web Apps", "JWT-Authenticated APIs", "SPAs & Mobile Backends"],
        "tools": ["jwt_tool", "http_probe", "auth_fuzz"],
        "ai_harnesses": ["strix"],
        "layers": ["auth_fuzz", "web_auth"],
        "bounty_impact": "High–Critical — token forgery enables full authentication bypass or admin escalation.",
    },
    {
        "id": "business_logic_tier",
        "name": "Business Logic, Mass Assignment & Tier-Escalation Testing",
        "category": "3. Authentication & Access Control",
        "description": (
            "Tests client-supplied privileged fields (role, plan, tier, is_pro, balance), workflow step "
            "skipping, replay/race conditions, and subscription/entitlement enforcement."
        ),
        "suitable_targets": ["Subscription / Freemium SaaS Apps", "E-Commerce & Billing Flows", "Admin/Role Portals"],
        "tools": ["autorize_engine", "auth_fuzz", "http_probe", "mitmproxy"],
        "ai_harnesses": ["strix", "stride_gpt"],
        "layers": ["auth_fuzz", "business_logic"],
        "bounty_impact": "High–Critical — directly targets tier-upgrade and financial-impact bounty objectives.",
    },
    {
        "id": "race_condition",
        "name": "HTTP/2 Single-Packet Race / Double-Spend (TOCTOU)",
        "category": "3. Authentication & Access Control",
        "description": (
            "Races the check-to-use window on state-changing endpoints: an HTTP/2 single-packet burst "
            "opens N concurrent streams, sends HEADERS + DATA-minus-final-byte per stream, then flushes "
            "the withheld last bytes in one TCP segment so every request passes the guard before the "
            "first commits; falls back to an HTTP/1.1 parallel last-byte / connection-pool burst when "
            "ALPN downgrades. Confirms double-redeem / double-spend / balance double-apply strictly via "
            "a before/after GET read-back state diff (applications > 1) plus Idempotency-Key detection."
        ),
        "suitable_targets": ["Coupon / Promo-Code Redemption", "Wallet, Credit & Loyalty Balance APIs", "One-Shot Reset/Invite Tokens", "Checkout & Flash-Sale Inventory", "Free-Trial / Entitlement Grants"],
        "tools": ["race_engine", "auth_fuzz", "http_repeater"],
        "ai_harnesses": ["strix"],
        "layers": ["race", "business_logic"],
        "bounty_impact": "High–Critical — double-redeem / double-spend directly causes financial loss; a top e-commerce bounty class.",
    },
    {
        "id": "sqli_assessment",
        "name": "SQL Injection Detection & Safe Read-Only Proof",
        "category": "4. Injection & Client-Side",
        "description": (
            "Tests query, body, cookie, and header parameters for SQL injection using boolean, error, "
            "and time-based techniques with safe, non-destructive DBMS banner verification."
        ),
        "suitable_targets": ["Database-Backed Web Apps", "Legacy Portals", "Search & Filter APIs"],
        "tools": ["sqlmap", "http_probe"],
        "ai_harnesses": ["strix"],
        "layers": ["web_sqli", "web_injection"],
        "bounty_impact": "Critical — verified SQLi typically awards maximum bounty tier.",
    },
    {
        "id": "xss_assessment",
        "name": "Reflected, Stored & DOM Cross-Site Scripting (XSS)",
        "category": "4. Injection & Client-Side",
        "description": (
            "Analyzes reflected parameters, rich-text/markdown renderers, and client DOM sinks for "
            "script execution and session/token hijacking impact."
        ),
        "suitable_targets": ["Web Applications", "SPAs", "Chat/Messaging Clients", "User-Generated Content Portals"],
        "tools": ["dalfox", "katana", "http_probe"],
        "ai_harnesses": ["strix"],
        "layers": ["web_xss"],
        "bounty_impact": "Medium–High — Stored/DOM XSS in authenticated apps or messengers.",
    },
    {
        "id": "command_injection_assessment",
        "name": "OS Command Injection & Server-Side Input Evaluation",
        "category": "4. Injection & Client-Side",
        "description": (
            "Tests parameters interacting with system utilities, file converters, or network diagnostics "
            "for OS command injection."
        ),
        "suitable_targets": ["Admin Panels", "Router/IoT Web UIs", "File Processing / Diagnostic APIs"],
        "tools": ["commix", "http_probe"],
        "ai_harnesses": ["strix"],
        "layers": ["web_injection"],
        "bounty_impact": "Critical — remote code execution (RCE) is top-tier bounty severity.",
    },
    {
        "id": "waf_ratelimit_audit",
        "name": "WAF Posture & API Rate-Limit / Quota Exhaustion Audit",
        "category": "4. Injection & Client-Side",
        "description": (
            "Fingerprints WAFs and measures bounded burst handling on expensive endpoints (AI/search/export/OTP) "
            "to verify missing rate limits or quota bypasses."
        ),
        "suitable_targets": ["AI/LLM-Backed Apps", "OTP/Login Endpoints", "Public APIs"],
        "tools": ["wafw00f", "api_exhaustion"],
        "ai_harnesses": [],
        "layers": ["api_exhaustion", "waf"],
        "bounty_impact": "Low–Medium — missing rate limits on auth/OTP or costly AI endpoints.",
    },
    {
        "id": "tls_crypto_audit",
        "name": "TLS/SSL Protocol, Cipher & Certificate Hygiene Audit",
        "category": "5. Network, Infrastructure & Wireless",
        "description": (
            "Inspects HTTPS/TLS services for deprecated protocols (SSLv3/TLS 1.0/1.1), weak ciphers, "
            "certificate expiry, and verified cryptographic flaws (filtering out false-positive OK lines)."
        ),
        "suitable_targets": ["HTTPS Web Apps", "API Gateways", "Mail/VPN/Messaging Servers"],
        "tools": ["testssl"],
        "ai_harnesses": [],
        "layers": ["tls"],
        "bounty_impact": "Low–Medium — supports defense-in-depth findings and downgrade chains.",
    },
    {
        "id": "network_port_enum",
        "name": "Network Port, Service & LAN Device Enumeration",
        "category": "5. Network, Infrastructure & Wireless",
        "description": (
            "Maps open TCP/UDP ports, running service versions, and exposed management/database ports "
            "(Redis, Postgres, MySQL, ADB, Telnet) across hosts or authorized LAN subnets."
        ),
        "suitable_targets": ["IP Ranges & Subnets", "LAN Devices & Routers", "Cloud Servers & Origin IPs"],
        "tools": ["nmap", "naabu", "lan_discovery", "device_identity", "bettercap"],
        "ai_harnesses": ["hexstrike_ai"],
        "layers": ["network"],
        "bounty_impact": "Medium–Critical — exposed unauthenticated databases or debug services.",
    },
    {
        "id": "smb_lan_services",
        "name": "SMB, SSH, WinRM & Internal Network Share Auditing",
        "category": "5. Network, Infrastructure & Wireless",
        "description": (
            "Checks SMB signing posture, anonymous share read/write access, and SSH/RDP/LDAP/WinRM "
            "configuration on authorized internal hosts."
        ),
        "suitable_targets": ["Corporate/Home LAN Hosts", "NAS Appliances", "Windows/Samba Servers"],
        "tools": ["netexec", "smbmap", "impacket"],
        "ai_harnesses": [],
        "layers": ["lan_shares"],
        "bounty_impact": "High — anonymous share access or weak internal service configurations.",
    },
    {
        "id": "wireless_wifi_audit",
        "name": "Authorized WiFi (WPA2/WPA3/WPS) Security Audit",
        "category": "5. Network, Infrastructure & Wireless",
        "description": (
            "Evaluates authorized wireless access points for WPS vulnerabilities, weak passphrases, "
            "and guest/IoT VLAN isolation."
        ),
        "suitable_targets": ["Authorized Home/Lab WiFi Networks", "Wireless Routers & APs"],
        "tools": ["wifite2", "bettercap"],
        "ai_harnesses": [],
        "layers": ["wifi"],
        "bounty_impact": "High — local network perimeter assessment for owned wireless gear.",
    },
    {
        "id": "sast_secrets_supply_chain",
        "name": "Static Code (SAST), Hardcoded Secrets & Supply-Chain Audit",
        "category": "6. Code, Firmware & Deep AI Chaining",
        "description": (
            "Audits local/open-source target repositories, containers, and hosts for code-level "
            "vulnerabilities, leaked credentials, and vulnerable dependencies."
        ),
        "suitable_targets": ["Open-Source Bounty Repos", "Local Codebases", "Docker Containers", "Linux Hosts"],
        "tools": ["semgrep", "gitleaks", "trivy", "lynis"],
        "ai_harnesses": ["vulnhuntr"],
        "layers": ["code_sast", "secrets", "host_hardening"],
        "bounty_impact": "High–Critical — source-assisted zero-day discovery and leaked secrets.",
    },
    {
        "id": "firmware_iot_analysis",
        "name": "Embedded Firmware & Router Appliance Analysis",
        "category": "6. Code, Firmware & Deep AI Chaining",
        "description": (
            "Extracts embedded firmware filesystems and audits router/IoT web and network interfaces "
            "for hardcoded credentials and known appliance flaws."
        ),
        "suitable_targets": ["Routers", "IoT Devices", "Firmware Images (.bin/.img)"],
        "tools": ["binwalk", "routersploit", "nmap"],
        "ai_harnesses": [],
        "layers": ["firmware", "router"],
        "bounty_impact": "High–Critical — hardcoded credentials or RCE in embedded appliances.",
    },
    {
        "id": "osint_account_posture",
        "name": "OSINT & Account Takeover Resilience Audit",
        "category": "6. Code, Firmware & Deep AI Chaining",
        "description": (
            "Audits DNS email security (SPF/DKIM/DMARC), public footprint, and local browser/endpoint "
            "hygiene for authorized account-takeover resilience assessments."
        ),
        "suitable_targets": ["Organizations & Domains", "Authorized Personal/Test Accounts"],
        "tools": ["theharvester", "sherlock"],
        "ai_harnesses": [],
        "layers": ["account_takeover"],
        "bounty_impact": "Low–Medium — phishing/spoofing and account-recovery weaknesses.",
    },
    {
        "id": "multi_agent_deep_assessment",
        "name": "Autonomous Multi-Agent AI Deep Chaining & Verification",
        "category": "6. Code, Firmware & Deep AI Chaining",
        "description": (
            "Delegates complex multi-step browser, proxy, and API chains to autonomous secondary AI "
            "sub-harnesses (Strix, Shannon, HexStrike) to validate high-impact bounty PoCs."
        ),
        "suitable_targets": ["Complex Web Applications", "Authenticated SPAs", "Multi-Step APIs", "High-Value Bug Bounties"],
        "tools": ["http_probe", "mitmproxy"],
        "ai_harnesses": ["strix", "shannon", "hexstrike_ai"],
        "layers": ["deep_exploit", "sub_harness"],
        "bounty_impact": "Critical — chains subtle signals into full Tier-A PoC reports.",
    },
)


def resolve_tool_health(
    spec: dict[str, Any],
    tools_root: Path,
    installed_set: set[str],
    *,
    tool_health: dict[str, dict[str, Any]] | None = None,
    force_ready: bool = False,
) -> tuple[str, str]:
    """Return ``(status, error)`` where status is ``READY``, ``BROKEN``, or ``MISSING``."""
    from harness.core.host_doctor import (
        TOOL_STATE_BROKEN,
        TOOL_STATE_MISSING,
        TOOL_STATE_READY,
        probe_executable,
    )

    if force_ready or spec.get("always_builtin"):
        return TOOL_STATE_READY, ""

    name = str(spec["tool"])
    aliases = [str(a) for a in (spec.get("aliases") or [])]
    lookup_keys = [name.lower(), *(a.lower() for a in aliases)]

    # 1. Authoritative HostDoctor health map takes precedence when available.
    if tool_health:
        expanded_keys = []
        for k in lookup_keys:
            expanded_keys.append(k)
            expanded_keys.append(k.replace("_", "-"))
            expanded_keys.append(k.replace("-", "_"))
        for key in expanded_keys:
            entry = tool_health.get(key)
            if entry is not None:
                st = str(entry.get("status") or "").upper()
                if st in (TOOL_STATE_READY, TOOL_STATE_BROKEN, TOOL_STATE_MISSING):
                    return st, str(entry.get("error") or "")

    # 2. Explicitly verified installed_set (from HostDoctor READY list).
    installed_low = {s.lower() for s in installed_set}
    if any(k in installed_low for k in lookup_keys):
        return TOOL_STATE_READY, ""

    # 3. Direct executable checks (never treat a bare directory as READY).
    for rel_key in ("bin_path", "venv_bin"):
        rel = spec.get(rel_key)
        if not rel:
            continue
        candidate = tools_root / str(rel)
        if candidate.is_symlink() and not candidate.exists():
            return TOOL_STATE_BROKEN, f"Broken symlink at {candidate}"
        if candidate.exists():
            if not candidate.is_file() or not os.access(candidate, os.X_OK):
                return TOOL_STATE_BROKEN, f"Executable at {candidate} is not runnable (missing +x)"
            ok, _cmd, _out, err = probe_executable([str(candidate)])
            if ok:
                return TOOL_STATE_READY, ""
            return TOOL_STATE_BROKEN, err or f"Health probe failed for {candidate}"

    # An existing venv_dir without a runnable venv_bin is BROKEN (e.g. empty ~/.tools/venvs/strix).
    venv_rel = spec.get("venv_dir")
    if venv_rel:
        vdir = tools_root / str(venv_rel)
        if vdir.exists():
            return (
                TOOL_STATE_BROKEN,
                f"Virtualenv exists at {vdir} but target executable for '{name}' is missing",
            )

    # An existing src_dir without a verified runnable entrypoint is BROKEN, not READY.
    src_rel = spec.get("src_dir")
    if src_rel:
        sdir = tools_root / str(src_rel)
        if sdir.exists():
            return (
                TOOL_STATE_BROKEN,
                f"Source directory exists at {sdir} but '{name}' has not passed executable verification",
            )

    if spec.get("kali_tool") and (tools_root / "bin" / "kali-run").exists():
        return TOOL_STATE_READY, ""

    for bin_name in (name, *aliases):
        found = shutil.which(bin_name)
        if found:
            ok, _cmd, _out, err = probe_executable([found])
            if ok:
                return TOOL_STATE_READY, ""
            return TOOL_STATE_BROKEN, err or f"Health probe failed for {found}"

    return TOOL_STATE_MISSING, ""


def is_tool_ready(
    spec: dict[str, Any],
    tools_root: Path,
    installed_set: set[str],
    *,
    tool_health: dict[str, dict[str, Any]] | None = None,
    force_ready: bool = False,
) -> bool:
    """Check whether a tool or complex AI sub-harness is genuinely runnable on this host."""
    status, _err = resolve_tool_health(
        spec,
        tools_root,
        installed_set,
        tool_health=tool_health,
        force_ready=force_ready,
    )
    return status == "READY"


def build_enriched_tool_catalog(
    *,
    tools_root: Path,
    installed_set: set[str],
    tool_health: dict[str, dict[str, Any]] | None = None,
    active_tool: str = "",
    planned_tools: set[str] | None = None,
    completed_tools: set[str] | None = None,
    runtime_state: dict[str, dict[str, Any]] | None = None,
    force_ready: bool = False,
) -> list[dict[str, Any]]:
    """Return every accessible tool & AI sub-harness with specialization, kind, and live status."""
    planned = {t.lower() for t in (planned_tools or set())}
    completed = {t.lower() for t in (completed_tools or set())}
    active_low = (active_tool or "").strip().lower()
    rt = runtime_state or {}

    items: list[dict[str, Any]] = []
    for spec in TOOL_SPECS:
        name = str(spec["tool"])
        aliases = [str(a).lower() for a in (spec.get("aliases") or [])]
        all_names = {name.lower(), *aliases}
        health_status, health_error = resolve_tool_health(
            spec,
            tools_root,
            installed_set,
            tool_health=tool_health,
            force_ready=force_ready,
        )
        ready = health_status == "READY"
        rstate = rt.get(name) or {}

        if active_low and active_low in all_names:
            status = "RUNNING"
        elif any(n in planned for n in all_names):
            status = "PLANNED"
        elif any(n in completed for n in all_names) or int(rstate.get("run_count", 0)) > 0:
            status = "COMPLETED"
        else:
            status = health_status

        items.append(
            {
                "tool": name,
                "aliases": aliases,
                "kind": str(spec["kind"]),
                "is_ai_harness": bool(spec["is_ai_harness"]),
                "specialization": str(spec["specialization"]),
                "category": str(spec["category"]),
                "description": str(spec["description"]),
                "risk_level": str(spec["risk_level"]),
                "attack_types": list(spec.get("attack_types") or []),
                "ready": ready,
                "health_status": health_status,
                "health_error": health_error,
                "status": status,
                "active_detail": str(rstate.get("active_detail") or ""),
                "last_target": str(rstate.get("last_target") or ""),
                "last_summary": str(rstate.get("last_summary") or ""),
                "last_duration_s": rstate.get("last_duration_s"),
                "run_count": int(rstate.get("run_count", 0)),
            }
        )
    return items


def build_live_attack_catalog(
    *,
    tools_catalog: list[dict[str, Any]],
    active_tool: str = "",
    active_layers: set[str] | None = None,
    planned_layers: set[str] | None = None,
    planned_tools: set[str] | None = None,
    completed_layers: set[str] | None = None,
    completed_tools: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Return all attack/assessment types with real-time RUNNING / PLANNED / COMPLETED / IDLE status."""
    ready_map = {t["tool"].lower(): bool(t["ready"]) for t in tools_catalog}
    for t in tools_catalog:
        for a in t.get("aliases") or []:
            ready_map[a.lower()] = bool(t["ready"])

    active_t = (active_tool or "").strip().lower()
    act_layers = {l.lower() for l in (active_layers or set())}
    pln_layers = {l.lower() for l in (planned_layers or set())}
    pln_tools = {t.lower() for t in (planned_tools or set())}
    done_layers = {l.lower() for l in (completed_layers or set())}
    done_tools = {t.lower() for t in (completed_tools or set())}

    rows: list[dict[str, Any]] = []
    for spec in ATTACK_TYPE_SPECS:
        t_names = [t.lower() for t in spec["tools"]]
        h_names = [h.lower() for h in spec["ai_harnesses"]]
        all_t = set(t_names + h_names)
        if "strix" in all_t:
            all_t.add("strixctl")
        if "testssl" in all_t:
            all_t.add("testssl.sh")
        if "hexstrike_ai" in all_t:
            all_t.add("hexstrike_mcp")
        spec_layers = {l.lower() for l in spec["layers"]}

        if (active_t and active_t in all_t) or (act_layers & spec_layers):
            live_status = "RUNNING"
        elif (pln_layers & spec_layers) or (pln_tools & all_t):
            live_status = "PLANNED"
        elif (done_layers & spec_layers) or (done_tools & all_t):
            live_status = "COMPLETED"
        else:
            live_status = "IDLE"

        ready_tools = [t for t in spec["tools"] if ready_map.get(t.lower(), False)]
        ready_harnesses = [h for h in spec["ai_harnesses"] if ready_map.get(h.lower(), False)]

        rows.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "category": spec["category"],
                "description": spec["description"],
                "suitable_targets": list(spec["suitable_targets"]),
                "tools": list(spec["tools"]),
                "ai_harnesses": list(spec["ai_harnesses"]),
                "ready_tools": ready_tools,
                "ready_harnesses": ready_harnesses,
                "ready": bool(ready_tools or ready_harnesses),
                "layers": list(spec["layers"]),
                "bounty_impact": spec["bounty_impact"],
                "status": live_status,
                "active_tool": active_t if (active_t and active_t in all_t) else "",
            }
        )
    return rows
