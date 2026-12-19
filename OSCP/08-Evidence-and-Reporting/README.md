---
title: 8. Evidence and reporting
description: Save the access conditions, command, result, and screenshot for each
  identity transition.
tags:
  - oscp
  - evidence
  - reporting
  - phase-guide
---

# 8. Evidence and reporting

[[OSCP/README|Main guide]] · [[OSCP/08-Evidence-and-Reporting/Writeup-Templates/Writeup-Template|Machine template]] · [[README#Exam rules|Exam rules]]

Use the [[Writeups/00-HTB-Solutions-Index|HTB writeup index]] to compare attack chains, and add reusable lessons to the relevant [[OSCP/00-TECHNIQUE-INDEX|technique note]] instead of copying them into another general reference.

## Collect as you work

Save the access conditions, command, result, and screenshot for each identity transition. Use descriptive local filenames such as `images/01-initial-access.png` and `images/02-privilege-escalation.png` beside the target note.

For exam-style proof, show the proof file at its original path in an interactive target shell together with the target IP. Submit proof through the control panel before the exam ends. See the [official guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) and the [[README#Exam rules|rules summary]].

Capture Linux context:

```bash
id
hostname
ip addr
date -u
```

Capture Windows context:

```bat
whoami
hostname
ipconfig
```

Then display the exercise's actual proof path using `cat` or `type`; do not substitute a copied local file. Keep enough terminal context to associate the result with the correct target.

## Screenshots and redaction

> Illustrate, don't decorate — every image should support a specific finding, not just prove activity.

- Zoom in on the relevant action; avoid full-desktop dumps with unrelated windows.
- After getting a shell, run `hostname` (and `id`/`whoami`) in the frame so the screenshot proves *which* system.
- Prefer copied CLI text over an image when the text alone makes the point — it is searchable and accessible.
- Redact with a flattened blackout overlay baked into the image, not a layer over it. If you must blur, use blocks at least half the font height; small pixelation and blur can be reversed (SmartDeblur, Unredacter).
- Never leave passwords, hashes, keys, PII, or PHI visible in evidence.

## Reporting discipline

> [!important] Three rules of reporting
> 1. **You must write the report** — clients pay for the report, not the test.
> 2. **Report as you go** — capture screenshots, command output, and a draft title/severity the moment you find something.
> 3. **Never paste raw scanner output** — always add business context and a concrete impact.

**Executive summary:** high-level and business-focused, no jargon; 3-6 key findings with clear impact; root causes and management-level fixes (structure, policy, technology); include what the org did *right*. A strong executive summary drives more change than a flawless test.

**Sensitive-data handling:** do not view or download PII/PHI (HIPAA, GLBA, GDPR). Demonstrate access by metadata instead — table name and row count, not the records themselves — and redact anything sensitive from the report.

## Report structure

The report is the deliverable the client pays for. Do not paste scanner output into a document and call it a report.

1. **Executive summary** — the most important section, written for non-technical leadership. Plain-language overview plus the business impact of the top 3-6 findings. A clean, succinct summary drives more change than a flawless test.
2. **Introduction** — one to three pages: dates, scope, objectives, rules of engagement, limitations, and team.
3. **Findings** — the technical core, ordered by severity, highest first. Each finding: description, risk/impact, evidence (annotated screenshots), and a concrete recommendation.
4. **Methodology** — step-by-step process and tools, so results are reproducible.
5. **Appendices** — long outputs (full vuln scans, host lists) that would clutter the body.

**Findings done right:**

- **Order by severity** — do not make readers scroll past low-risk items to reach the critical one.
- **Root cause** — explain why the issue exists and how to prevent the whole class of it, not just the one instance.
- **Verification steps** — tell the client how to confirm the fix worked.

**Presentation quality** affects credibility: be consistent (spacing, fonts, headings), keep graphics readable, use color deliberately and accessibly (never rely on color alone), and annotate screenshots (arrows/boxes on the key detail) rather than leaving them to speak for themselves.

> [!tip] Report references
> Brian King, *Hack for Show, Report for Dough*. Sample reports: [juliocesarfort/public-pentesting-reports](https://github.com/juliocesarfort/public-pentesting-reports).

## Write the reproducible chain

- Starting state: target, services, supplied access, and attacker's network context.
- Enumeration: the observation that justified the chosen technique.
- Initial access: request/command, exploit source, edits, listener, and resulting identity.
- Escalation or lateral movement: prerequisites, commands, identity changes, and evidence.
- Result: objective achieved, evidence paths, and relevant cleanup.
- Lessons: missed clue, failed assumption, and one change for the next practice run.

## Final review

- [ ] Commands are in execution order and identify where they ran.
- [ ] IPs, hostnames, users, and ports agree across notes and screenshots.
- [ ] Screenshots are readable and correctly captioned.
- [ ] Modified exploit code and reasons for the changes are recorded.
- [ ] Each local image link renders without network access.
- [ ] Required objectives and submission steps have been checked against the current guide.

The screenshot inventory is in [[OSCP/Image-Audit|Image audit]]. Missing historical images are marked in their original context until the originals can be restored.
