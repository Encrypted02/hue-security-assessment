# Philips Hue Bridge — Local Network Security Assessment

**Author:** Encrypted02
**Date:** March 8, 2026
**Target:** Philips Hue Bridge BSB002 (API v1.75.0)
**Environment:** Home lab / authorized personal network
**Tools:** Kali Linux (WSL2), nmap, curl, jq

---

## Overview

This documents a local network security assessment of a Philips Hue Bridge, performed as part of an IoT attack surface exploration exercise. The goal was to enumerate what an attacker with LAN access could discover and exploit without prior credentials.

**Note:** IP addresses, device identifiers, and client names have been sanitized for publication.

**Scope:** Local LAN only. No cloud/remote exploitation. Authorized personal hardware.

---

## Methodology

```
Passive Discovery → Port Scan → Service Enumeration → API Reconnaissance → Auth Bypass Attempt → Authenticated Access
```

MITRE ATT&CK mapping:
- `T1046` — Network Service Discovery
- `T1580` — Cloud Infrastructure Discovery (IoT variant)
- `T1078` — Valid Accounts (API key registration)
- `T0831` — Manipulation of Control (physical environment impact)

---

## Phase 1 — Host Discovery

Standard ping sweep across the local `/24` subnet:

```bash
nmap -sn 192.168.1.0/24
```

**Result:** 5 live hosts identified. Target at `192.168.1.171`.

Initial fingerprint:
```bash
sudo nmap -sS -O --open 192.168.1.171
```

```
PORT     STATE SERVICE
80/tcp   open  http
443/tcp  open  https
8080/tcp open  http-proxy
OS: Linux (nginx)
```

Port 8080 banner identified as **OpenPegasus WBEM CIM server** — common on embedded Linux management interfaces.

---

## Phase 2 — Service Enumeration

### Unauthenticated API Disclosure

The Hue bridge exposes device metadata without any authentication:

```bash
curl -sk https://192.168.1.171/api/nouser/config | jq
```

```json
{
  "name": "Hue Bridge",
  "datastoreversion": "183",
  "swversion": "1975170000",
  "apiversion": "1.75.0",
  "mac": "xx:xx:xx:xx:xx:xx",
  "bridgeid": "REDACTED",
  "modelid": "BSB002"
}
```

**Finding:** Device model, firmware version, MAC address, and bridge ID exposed with zero authentication. Sufficient for fingerprinting and targeted exploit lookup.

### Debug Interface Exposed

```bash
curl -sk http://192.168.1.171/debug/clip.html
```

**Result:** Full CLIP API Debugger returned — a browser-accessible REST console allowing GET/PUT/POST/DELETE against the bridge API from any LAN host.

**Severity:** Medium — No auth required to access the debug interface. Allows interactive API exploration from any device on the network.

---

## Phase 3 — Authentication Testing

### API Key Registration (Link Button Required)

```bash
curl -sk -X POST http://192.168.1.171/api \
  -d '{"devicetype":"kali#recon"}' | jq
```

**Without button press:**
```json
[{"error": {"type": 101, "description": "link button not pressed"}}]
```

**Auth mechanism analysis:**
- Registration requires physical button press on the device (30-second window)
- No rate limiting observed on POST attempts
- No lockout after repeated failures

**Attack vectors without physical access:**
1. **DNS Rebinding (CVE-2018-7171 style)** — Trick bridge into accepting requests from attacker-controlled domain
2. **Existing key theft** — Extract cached API keys from Hue app data on compromised mobile device
3. **Network position** — ARP spoofing to intercept app ↔ bridge traffic and capture API keys in transit (HTTP)

---

## Phase 4 — Authenticated Enumeration

Physical button pressed. API key registered:

```bash
curl -sk -X POST http://192.168.1.171/api \
  -d '{"devicetype":"kali#recon"}' | jq
```

```json
[{"success": {"username": "UEbPUCvkmK2MGUSqOWqRwLNf0nAsQHPLlP2cdprk"}}]
```

### Lights

```bash
curl -sk http://192.168.1.171/api/$KEY/lights | jq
```

**Result:** 2x Philips Hue Play bars enumerated with full state, color mode, brightness, reachability, and firmware version.

- Light 1: `Tv light 1` — Hue Play, firmware 1.122.8
- Light 2: `Tv light 2` — Hue Play, firmware 1.122.8

### Groups / Rooms

- Group 1: `Bedroom` (both lights)
- Group 201: `Entertainment area 2` (TV sync group, Ambilight-style)

### Registered API Clients (Whitelist Dump)

```bash
curl -sk http://192.168.1.171/api/$KEY/config | jq '.whitelist'
```

**23 registered API keys discovered.** Notable findings:

| Client Name | Last Active | Notes |
|---|---|---|
| `Hue#Owner's old iPhone` | 2022-02-21 | Owner's previous phone. Key never revoked |
| `Hue Essentials#AFTMM` | 2022-08-28 | Amazon Fire TV integration |
| `Hue#Owner's iPhone` | 2022-10-05 | Owner's device |
| `HueSyncMusic` | 2026-01-24 | Active — music sync app |
| `CORSAIR iCUE#` | 2024-10-05 | RGB peripheral integration |
| `Hue Sync#OWNER-PC` | 2025-12-27 | Most recent PC sync client |
| `Hue#iPhone` | 2026-03-08 | Active today |
| `kali#recon` | 2026-03-08 | This assessment |

**Key finding:** Two API keys registered in February 2022 from a previous phone are still active and were never revoked. Stale keys from retired or lost devices are a persistent risk: anyone who ever gets that phone, its backup, or its stored key keeps full control of the bridge until the key is removed.

**Key sprawl:** 23 total keys across 4 years. No evidence of any key rotation or revocation policy.

---

## Phase 5 — Impact Demonstration

Full physical environment control via API:

```bash
# Turn lights on at full brightness
curl -sk -X PUT http://192.168.1.171/api/$KEY/groups/1/action \
  -d '{"on":true,"bri":254}' | jq

# Trigger alert flash sequence
curl -sk -X PUT http://192.168.1.171/api/$KEY/groups/1/action \
  -d '{"alert":"lselect"}' | jq

# Turn off
curl -sk -X PUT http://192.168.1.171/api/$KEY/groups/1/action \
  -d '{"on":false}' | jq
```

**Result:** Complete control over lighting state, color, brightness, and alert sequences.

In an enterprise or smart building context this maps to **physical environment manipulation** — a demonstrable impact beyond data exfiltration.

---

## Findings Summary

| # | Finding | Severity | Auth Required |
|---|---|---|---|
| 1 | Device info exposed via unauthenticated API | Low | No |
| 2 | CLIP debug console exposed on LAN | Medium | No |
| 3 | No rate limiting on API key registration endpoint | Low | No |
| 4 | Stale API keys from old devices never revoked (23 total) | Medium | Yes |
| 5 | API keys transmitted over HTTP (port 80) | Medium | N/A |
| 6 | Full device control once API key obtained | Critical | Yes |

---

## Recommendations

**For homeowners / defenders:**

1. **Revoke unused API keys** — Remove all keys you don't recognize via the Hue app (Settings → My Hue system → Apps)
2. **Disable the debug interface** — `/debug/clip.html` should not be reachable; consider firewall rules blocking port 80/443 to the bridge except from trusted hosts
3. **Isolate IoT on a separate VLAN** — Bridge should not be on the same network segment as workstations
4. **Enable HTTPS only** — Avoid sending API keys over HTTP; pin traffic to port 443
5. **Audit registered apps periodically** — Any key you don't recognize should be revoked immediately

**VLAN segmentation architecture:**
```
[Workstations]  VLAN 10  ──┐
[Servers/Lab]   VLAN 20  ──┼──▶ Router/Firewall ──▶ Internet
[IoT Devices]   VLAN 30  ──┘
     │
     └── No L3 route to VLAN 10/20
         Hue bridge only reachable from VLAN 30
```

---

## Detection Opportunities

If you're running a SIEM or home IDS (Zeek, Suricata), watch for:

- **Unusual POST to `/api`** — New API key registration attempts
- **Repeated 101 errors** — Brute-force button-press simulation attempts
- **API calls from unexpected source IPs** — Lateral movement from compromised LAN host
- **Bulk GET across all endpoints** — Reconnaissance pattern (lights, groups, scenes, sensors in rapid succession)

**Zeek HTTP log query (if applicable):**
```
cat http.log | zeek-cut ts id.orig_h uri method | grep "192.168.1.171"
```

---

## Environment

```
Attacker:  Kali Linux (WSL2) — 192.168.1.x
Target:    Philips Hue Bridge BSB002 — 192.168.1.171
Network:   Local LAN /24
Auth:      Physical button press (authorized)
```

---

## References

- [Philips Hue API Documentation](https://developers.meethue.com/develop/hue-api/)
- [CVE-2020-6007 — Hue DNS Rebinding](https://nvd.nist.gov/vuln/detail/CVE-2020-6007)
- [CVE-2018-7171 — Hue Bridge Unauthorized Access](https://nvd.nist.gov/vuln/detail/CVE-2018-7171)
- [MITRE ATT&CK T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [MITRE ATT&CK T0831 — Manipulation of Control](https://attack.mitre.org/techniques/T0831/)

---

*This assessment was performed on personal, authorized hardware for educational and portfolio purposes.*
