---
title: Defining terms
description: The separator -s '|' splits each record into fields.
tags:
  - oscp
  - planning
  - recon
---

# Defining terms

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

## CLI practice — separate evidence from conclusions

```bash
printf '%s\n' 'Type|Record' 'Scope|Local lab only' 'Observation|TCP 443 open' 'Inference|Possibly HTTPS' 'Finding|Unconfirmed' | column -t -s '|'
```

The separator `-s '|'` splits each record into fields. The table keeps the inferred protocol separate from the observed port state.

## Distinguish observations from findings

| Term                | Meaning in my notes                                                   |
|---------------------|-----------------------------------------------------------------------|
| Scope               | Assets and activities covered by the authorization                    |
| Rules of engagement | Constraints on timing, methods, data handling and escalation          |
| Host                | A system. An IP address may be shared or reassigned.                  |
| Endpoint            | An address, transport and port, with the hostname when relevant       |
| Service             | Software or protocol responding at an endpoint                        |
| Exposure            | A resource reachable from a particular network location               |
| Vulnerability       | A weakness with a security consequence                                |
| Finding             | A documented issue supported by evidence and an explanation of impact |

**Example** — “TCP 443 was open” is an observation. “The application exposed private records” requires separate evidence. Record each claim at the level the evidence supports.

## Core definitions

| Term          | Definition                                                                                                                                       |
|---------------|--------------------------------------------------------------------------------------------------------------------------------------------------|
| Vulnerability | Flaw or weakness a threat actor can exploit (buffer overflow, misconfiguration, weak/default creds). CWE = weakness types; CVE = specific flaws. |
| Exploit       | Code or technique that leverages a vulnerability (public exploit, web shell upload).                                                             |
| Threat        | Agent or actor that can cause harm (human attacker, worm, user clicking links, misdirected scanner).                                             |
| Risk          | Potential for loss or damage, often modeled as Risk = Likelihood x Impact.                                                                       |

## Assessment types

| Engagement               | Focus                                                                                           |
|--------------------------|-------------------------------------------------------------------------------------------------|
| Pen test                 | Identify and *exploit* flaws that cause business harm (tests preventive controls / technology). |
| Red team                 | Emulate real-world TTPs to test detection and response (tests defenders / people).              |
| Purple team              | Red + blue working together to tighten the feedback loop with detection/response metrics.       |
| Vulnerability assessment | Identify, quantify, and rank flaws *without* exploitation.                                      |
| Security audit           | Test against a fixed, predetermined standard using detailed checklists.                         |

**Common test types:** network services, assumed breach (best for AD / file share / client-side flaws), web app, social engineering, wireless, physical, product security, enterprise (everything in scope).

**Attack phases:** Recon -> Scanning -> Exploitation -> Post-exploitation (plus *Maintaining Access* and *Covering Tracks* for adversaries and red teams). Jump around pragmatically, but circle back for thoroughness.
