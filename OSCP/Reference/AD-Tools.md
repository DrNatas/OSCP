---
title: AD tools — which tool, when
description: Pick the right Active Directory tool for the task, then jump to its syntax
  in the command bible.
tags:
  - oscp
  - active-directory
  - tools
  - reference
---

# AD tools — which tool, when

Pick by task; syntax lives in the [[OSCP/Reference/Active-Directory|AD command bible]]. This page answers *"what do I reach for"*, not *"what's the flag"*.

## Enumeration

| Need                                  | Tool                                          | Syntax                                                                              |
|---------------------------------------|-----------------------------------------------|-------------------------------------------------------------------------------------|
| Null/guest SMB & RID brute            | `rpcclient`, `nxc smb`                        | [[OSCP/Reference/Active-Directory#rpcclient|rpcclient]] · [[OSCP/Reference/Active-Directory#NetExec|NetExec]] |
| Sweep creds across hosts, spray, exec | `netexec (nxc)`                               | [[OSCP/Reference/Active-Directory#NetExec|NetExec]]                                              |
| LDAP objects, users, groups, LAPS     | `ldapsearch`, `nxc ldap`, `bloodyAD`          | [[OSCP/Reference/Active-Directory#bloodyAD|bloodyAD]]                                            |
| Map attack paths graphically          | `bloodhound-python` / SharpHound → BloodHound | [[OSCP/Reference/Active-Directory#BloodHound|BloodHound]]                                        |
| Password policy before spraying       | `nxc --pass-pol`, `rpcclient getdompwinfo`    | [[OSCP/Reference/Active-Directory#NetExec|Password policy]]                  |

## Tickets & Kerberos

| Need                              | Tool                                          | Syntax                                                                                          |
|-----------------------------------|-----------------------------------------------|-------------------------------------------------------------------------------------------------|
| Request a TGT (password/hash/AES) | `kinit`, `impacket-getTGT`                    | [[OSCP/Reference/Access-and-Transfers#Kerberos|Access & transfers → Kerberos]]                               |
| AS-REP roast / Kerberoast         | `impacket-GetNPUsers`, `impacket-GetUserSPNs` | [[OSCP/Reference/Active-Directory#AS-REP Roasting|AS-REP]] · [[OSCP/Reference/Active-Directory#Kerberoasting|Kerberoast]] |
| Windows-side ticket ops, S4U, PTT | `Rubeus.exe`                                  | [[OSCP/Reference/Active-Directory#Rubeus|Rubeus]]                                                            |
| Forge silver/golden tickets       | `impacket-ticketer`                           | [[OSCP/Reference/Active-Directory#Silver Tickets|Silver]] · [[OSCP/Reference/Active-Directory#Golden Tickets|Golden]]     |
| Convert kirbi ↔ ccache            | `impacket-ticketConverter`                    | [[OSCP/Reference/Access-and-Transfers#Ticket Conversion|Ticket conversion]]                                  |

## ACL abuse, certs, delegation

| Need                                        | Tool                             | Syntax                                                                   |
|---------------------------------------------|----------------------------------|--------------------------------------------------------------------------|
| Read/modify objects, reset passwords        | `bloodyAD`                       | [[OSCP/Reference/Active-Directory#bloodyAD|bloodyAD]]                                 |
| Shadow credentials (msDS-KeyCredentialLink) | `pywhisker`, `certipy shadow`    | [[OSCP/Reference/Active-Directory#Shadow Credentials|Shadow credentials]]             |
| AD CS enumeration & ESC abuse               | `certipy-ad`                     | [[OSCP/Reference/Active-Directory#AD CS (Active Directory Certificate Services)|AD CS]] |
| On-host AD recon (PowerShell)               | `PowerView.ps1`, `SharpView.exe` | local: `OSCP/resources/windows/`                                         |

## Credential access & movement

| Need                              | Tool                                              | Syntax                                                                                  |
|-----------------------------------|---------------------------------------------------|-----------------------------------------------------------------------------------------|
| DCSync / dump secrets             | `impacket-secretsdump`, `nxc --ntds`              | [[OSCP/Reference/Active-Directory#DCSync|DCSync]]                                                    |
| Pass-the-hash, exec               | `impacket-psexec/wmiexec`, `nxc`, `evil-winrm`    | [[OSCP/Reference/Active-Directory#Pass the Hash|PtH]] · [[OSCP/Reference/Active-Directory#Evil-WinRM|Evil-WinRM]] |
| Dump LSASS / tickets on host      | `mimikatz.exe`, `SharpKatz.exe`, `Rubeus.exe`     | local: `OSCP/resources/windows/`                                                        |
| Coerce + relay auth               | `PetitPotam`/`coerce_plus`, `impacket-ntlmrelayx` | [[OSCP/Reference/Active-Directory#Impacket Reference|Coercion & relay]]                         |
| Poison name resolution for hashes | `responder`, `mitm6`                              | [[OSCP/06-Active-Directory/04-Name-Resolution-Poisoning|LLMNR/NBT-NS poisoning]]           |

## Local binaries in this vault

`OSCP/resources/windows/` ships ready-to-drop copies of: `mimikatz.exe`, `Rubeus.exe`, `SharpKatz.exe`, `SharpView.exe`, `Seatbelt.exe`, `PowerView.ps1`, `PowerUp.ps1`, `PsExec.exe`/`PsExec64.exe`, `RunasCs.exe`, `spray-passwords.ps1`. SeImpersonate escalation binaries live in `OSCP/exploits/` (PrintSpoofer, GodPotato, SharpEfsPotato).

## See also

- [[OSCP/Reference/Active-Directory|AD command bible]] · [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration technique]] · [[OSCP/Reference/Tools-Catalog|Tool catalog (download URLs)]]
