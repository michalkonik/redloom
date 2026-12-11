---
name: pen-test-device
description: Authorized endpoint, laptop, server, VM, or NAS security assessment verifying network exposure, share permissions, and OS/container CVEs via bounties-hunter. Input - target device host/IP.
---
# /pen-test-device

## Purpose
Determine whether an attacker on LAN or WAN can read files or execute commands on an owned or authorized device.

## Workflow
1. Discover reachable services over IPv4 and IPv6 (`nmap -sV -Pn`, `avahi-browse`, `arp-scan`).
2. Audit SMB/NFS/WebDAV/SSH/RDP/WinRM/ADB exposure and signing posture (`netexec`, `smbmap`, `impacket`).
3. Run authorized host/package/container CVE and baseline posture checks (`osquery`, `Lynis`, `Trivy`).
4. Certify every finding deterministically via Tier A/B verifiers and produce Markdown/SARIF handoff artifacts.
