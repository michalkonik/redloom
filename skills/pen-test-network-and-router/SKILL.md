---
name: pen-test-network-and-router
description: Authorized LAN, WAN, IPv4/IPv6, and router admin plane security assessment via bounties-hunter. Input - router IP or CIDR allowlist.
---
# /pen-test-network-and-router

## Purpose
Verify whether an attacker on WAN or LAN can access the router admin plane, bypass VLAN segmentation, or reach exposed internal services.

## Workflow
1. Confirm router IP/CIDR allowlist and maintenance window; keep `scope-guard` active.
2. Enumerate IPv4 and IPv6 (`-6`) open ports, service versions, and CPEs with `nmap` + NSE vuln scripts and `arp-scan`/`avahi-browse`.
3. Scan router/IoT web admin interfaces with `Nuclei` (`-tags router,iot,kev`) and inspect TLS hygiene via `testssl.sh`.
4. Check UPnP/SSDP/SNMP/TR-069 exposure, VLAN isolation, and optional offline firmware inspection (`binwalk` / `EMBA`).
5. Emit deterministic Tier A/B proof artifacts with SHA256 hashes and Markdown/SARIF handoff.
