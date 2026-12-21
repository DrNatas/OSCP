# Notes organization

The entry point is the [methodology map](00-METHODOLOGY-MAP.md) (kill-chain navigator) and the [repository README](README.md) (workflow + exam-day guide). Command syntax lives under the [topic command reference](OSCP/Reference/00-Reference-Index.md); reusable attack patterns in the [technique index](OSCP/00-TECHNIQUE-INDEX.md).

The [writeup inventory](Writeups/00-HTB-Solutions-Index.md) lists the machine writeups present; the [image audit](OSCP/Image-Audit.md) tracks screenshot recovery.

## 2026-12-18 reorganization

Restructured `OSCP/` for exam-day speed. Writeups, exploits, resources, and Copilot logs were left untouched.

**Flattened self-repeating folders** (file moved up, redundant subfolder removed):

- `02-Enumeration/Enumeration/` and `02-Enumeration/Techniques/Cross-Platform/` → `02-Enumeration/` (AD note renamed to `01-AD-Enumeration.md`)
- `03-Initial-Access/Techniques/Web/` → `03-Initial-Access/Web/` (SQL note renamed `01-SQL-Injection-Path.md`)
- `04-Linux-Escalation/Techniques/Linux/` → `04-Linux-Escalation/`
- `05-Windows-Escalation/Techniques/Windows/` → `05-Windows-Escalation/`
- `06-Active-Directory/Techniques/Active-Directory/` → `06-Active-Directory/`
- `07-Pivoting/Techniques/Cross-Platform/` → `07-Pivoting/`

**Deleted redundant navigation stubs** (pure link lists already in the methodology map): the six `00-*-Index.md` stubs under `02-Enumeration`, `03-Initial-Access/Exploitation` (and `/Web`), `03-Initial-Access/Payloads`, `07-Pivoting/Post-Exploitation`, `08-Evidence-and-Reporting/Writeup-Templates`; the `03-Initial-Access/Payloads/Custom-Scripts/README.md` stub; and the thin `Tools-Reference/` folder (its tool→writeup table merged into `Reference/Tools-Catalog.md`).

**New notes created** (map linked to these before they existed):

- `02-Enumeration/External-Recon.md` — passive OSINT (DNS, ASN, breach data, dorks).
- `06-Active-Directory/04-Name-Resolution-Poisoning.md` — Responder/mitm6 capture and relay workflow.
- `Reference/AD-Tools.md` — "which AD tool, when" picker into the command bible.
- `Reference/Sliver.md` — Sliver C2 cheat sheet (verify against installed version).
- `Reference/Exam-Cheatsheet.md` — one-screen scan→report flow.

**Content filed from Copilot conversation logs** (logs themselves untouched):

- `KRB5_CONFIG=/dev/stdin kinit … <<EOF` inline-config trick → `03-Initial-Access/Access-and-Transfers.md` (Kerberos section).
- Evil-WinRM Kerberos FQDN / empty-ccache pitfalls → `Reference/Active-Directory.md` (Evil-WinRM section).
- msfvenom encoder usage (`-l encoders`, `-i`, `-b`, shikata/x64) → `Reference/Shells.md`.

**Pulled forward from `08-Evidence-and-Reporting/Archive/`** (archive originals kept in place):

- FODHelper UAC bypass (absent from active notes) → `Reference/Windows.md`. Other archive tools (coercer, dcomexec, juicypotato, impacket variants) were already covered under current names, so nothing else was duplicated.

**Moved to `Reference/Metasploit-Course-Notes.md`:** the course walkthrough, kept distinct from `Reference/Metasploit.md` (the concise command reference).

All internal links, wikilinks, and the methodology canvas node paths were repointed to the new locations. Backups from before the change: `OSCP-pre-reorg-backup-2026-12-18.tar`.
