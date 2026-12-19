---
title: Pre-engagement
description: The first line gives the new file path. The remaining lines identify
  three missing decisions. Fill these in from the written authorization before testing.
tags:
  - oscp
  - planning
  - recon
---

# Pre-engagement

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

## CLI practice — create a private scope record

```bash
work=$(mktemp -d)
cat > "$work/scope.txt" <<'EOF'
Authorized by: pending
Scope: local lab only
Exclusions: all external systems
Start and end UTC: pending
Stop condition: unexpected service impact
Emergency contact: pending
EOF
echo "$work/scope.txt"
grep -n pending "$work/scope.txt" 
```

The first line gives the new file path. The remaining lines identify three missing decisions. Fill these in from the written authorization before testing.

## Define scope and stop conditions

Before starting, write down who authorized the work and what would count as completion. For a practice machine, use the lab brief as the source.

- [ ] Record the objective, permitted hosts and explicit exclusions.
- [ ] Confirm the time window, time zone and permitted activities.
- [ ] Note shared infrastructure and any restrictions on service disruption.
- [ ] Identify the contact for unexpected outages or sensitive data.
- [ ] Agree on evidence storage, retention, cleanup and reporting.

**Scope decision** — An approved hostname redirects to a third-party login provider. Record the redirect and leave the provider outside the test until its scope is confirmed.

[[OSCP/Reference/Engagement-Methodology|Engagement methodology]]

## Pre-engagement checklist

1. **Goals.** Ask *"What data or process, if compromised, would cause the greatest impact?"* and *"Why is this test happening?"*
2. **Written permission (get-out-of-jail-free card).** Internal memo signed by a CIO/exec if testing is not in your job description; external contracts need an NDA, limitation of liability, indemnification, IP ownership, and insurance (often $1M-$5M+).
3. **Scope.** Explicit IPs, subnets, domains, apps, and *exclusions*. Get third-party permission before testing ISP/SaaS/managed gear. Confirm before attacking newly discovered assets.
4. **Rules of engagement (RoE).**
   - Pre-approve safe actions (scanning, password guessing, normal logins).
   - Require explicit or maintenance-window approval for risky actions (Responder, lockout-prone spraying, volatile exploits).
   - DoS is rarely authorized.
   - Define dates, times, and whether testing is **announced vs. unannounced** (beware shunning on unannounced tests) and **zero-knowledge vs. full-knowledge** (full/partial is usually more cost-effective and safer).
5. **Sensitive data handling.** Do *not* view or download PII/PHI (HIPAA, GLBA, GDPR). Redact from reports. Prove access via metadata or record counts (DB table name + row count).
6. **Kickoff call.** Exchange 24/7 contact info (for crashes, prior intrusions, deconfliction), pick encrypted delivery, and schedule daily or twice-weekly debriefs.

## Testing infrastructure

- **Dedicated and unique:** fresh attack VMs per engagement (prevents cross-contamination; scrub client data afterward). Never use your daily driver (attack boxes lack AV/EDR/firewalls).
- **Drop boxes (internal):** physical minicomputer/laptop (use full-disk encryption or encrypted containers; scrub before shipping) or a client-provisioned VM. Use **bridged** networking (not NAT) when physically on the target LAN.
- **Shell prompts to recognize:** `C:\>` (cmd), `PS C:\>` (PowerShell), `$` / `%` (Linux user), `#` (Linux root), `msf6 >` (Metasploit), `meterpreter >`.
- **Team tooling:** knowledge base (Obsidian/OneNote/Confluence), password vault (1Password/KeePass), Git for code, a common findings library, Dradis/PlexTrac for collaboration.
