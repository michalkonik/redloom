---
name: pen-test-wifi-network
description: Authorized wireless penetration test (pen-test) assessing WPA2/WPA3-SAE/PMF/WPS posture and Guest/IoT VLAN isolation via bounties-hunter. Input - allowlisted SSID.
---
# /pen-test-wifi-network

## Purpose
Assess whether an unauthorized client can join an allowlisted WiFi SSID or pivot from Guest/IoT wireless networks onto the internal LAN.

## Workflow
1. Confirm the exact SSID is listed in `allowlist.json` (`ssids`) and verify monitor-mode adapter readiness (`harness doctor`).
2. Classify security mode (WPA3-SAE vs WPA2-PSK, PMF required/optional, WPS status).
3. Run operator-gated wireless posture verification (`hcxdumptool`/`hcxtools`/`wifite2`/`PSKracker`/`hashcat`) and NetworkManager lease + isolation checks.
4. Verify all Tier A/B proofs deterministically and export the handoff report.
