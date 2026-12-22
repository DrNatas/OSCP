---
title: Evil-WinRM over Kerberos (export is shell-scoped)
description: Evil-WinRM authenticates over Kerberos by reading the KRB5CCNAME you
  export, but that export only lives in the current shell — a new tab or pane loses
  it and the login fails until you re-export.
tags:
  - oscp
  - techniques
  - windows
  - active-directory
  - kerberos
  - evil-winrm
  - gotcha
---

# Evil-WinRM over Kerberos (export is shell-scoped)

[[OSCP/05-Windows-Escalation/Kerberos TGT|Kerberos TGT acquisition]] · [[OSCP/05-Windows-Escalation/Remote-Access|Remote access]] · [[OSCP/05-Windows-Escalation/README|Phase guide]] · [[OSCP/Reference/Active-Directory|AD reference]]

> [!danger] `export` only applies to the current shell
> `export KRB5CCNAME=...` sets the variable **for this shell process and its children, nothing else**. Open a **new terminal tab, a tmux pane, an SSH session, or a `sudo` shell** and the variable is **gone** — Evil-WinRM there has no ticket to read and fails with `No Kerberos credentials available`. The export does **not** persist across reboots, does not reach other windows, and vanishes when you close the shell. **Re-export in every shell you run Evil-WinRM from.**

## The flow

Evil-WinRM reads the exported cache and requests an `HTTP/<TARGET_FQDN>` service ticket for you — no `-u`/`-p` needed. The realm passed to `-r` must be **uppercase**.

```bash
export KRB5CCNAME=FILE:/tmp/<USERNAME>.ccache     # FILE: prefix + absolute path
evil-winrm -i <TARGET_FQDN> -r <REALM>            # WinRM over HTTP  (5985)
evil-winrm -i <TARGET_FQDN> -r <REALM> -S         # WinRM over HTTPS (5986)
```

## Why a fresh shell breaks it

An environment variable is attached to the shell process. `export` marks it so **child** processes inherit it — `evil-winrm` launched from that same shell sees it. But a sibling shell (new tab/pane/SSH) is a **separate process with its own environment**; it never inherited this one, so `KRB5CCNAME` is unset there.

```bash
echo "$KRB5CCNAME"      # empty in a fresh shell → the ticket is invisible to evil-winrm
klist                   # "No credentials cache found" confirms the shell can't see it
```

The `.ccache` file on disk is fine — the problem is only that **this shell was never told where it is**. Point it again and the same ticket works:

```bash
export KRB5CCNAME=FILE:/tmp/<USERNAME>.ccache
klist                   # krbtgt principal reappears → re-run evil-winrm
```

> [!tip] Make it survive new shells
> Pick the scope you actually need:
> - **One command, no export** — set it inline, affects only that process:
>   ```bash
>   KRB5CCNAME=FILE:/tmp/<USERNAME>.ccache evil-winrm -i <TARGET_FQDN> -r <REALM>
>   ```
> - **Every future shell this session** — append the export to `~/.bashrc` / `~/.zshrc` (remember to remove it on cleanup, and it still won't touch shells already open):
>   ```bash
>   echo 'export KRB5CCNAME=FILE:/tmp/<USERNAME>.ccache' >> ~/.zshrc
>   ```
> - **A reusable helper** — drop the export into a small sourced script you `source kerb.sh` in each new shell, so one line restores the ticket, the realm, and `/etc/hosts` assumptions together.

## Checklist when Evil-WinRM "suddenly" fails

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| Worked a minute ago, fails in a new tab | `export` was in the **old** shell only | Re-export `KRB5CCNAME` here |
| `No Kerberos credentials available` | Variable unset or wrong path | `echo "$KRB5CCNAME"`, then re-export the absolute path |
| `klist` shows "No credentials cache found" | This shell can't see the cache | Export again; confirm the `.ccache` still exists on disk |
| Ticket visible but login fails | Ticket itself expired, or SPN/rights issue | See [[OSCP/05-Windows-Escalation/Kerberos TGT#Troubleshooting\|Kerberos TGT troubleshooting]] |

## See also

- [[OSCP/05-Windows-Escalation/Kerberos TGT|Kerberos TGT acquisition]] — request, cache, verify, and use the ticket
- [[OSCP/03-Initial-Access/Access-and-Transfers#Inline krb5.conf without editing /etc/krb5.conf|Inline krb5.conf trick]] — run without editing `/etc/krb5.conf`
- [[OSCP/Reference/Active-Directory|Active Directory reference]] — Kerberos flags across tools
