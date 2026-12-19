---
title: 6. Active Directory
description: Use NetExec (nxc) first for routine SMB and LDAP inventory in the authorized
  lab.
tags:
  - oscp
  - active-directory
  - phase-guide
---

# 6. Active Directory

## Primary CLI tool — NetExec

Use NetExec (`nxc`) first for routine SMB and LDAP inventory in the authorized lab. Keep the target list narrow and record the domain controller, account context, timestamp and scope.

```bash
# NXC quick reference: nxc smb --help
nxc --version  # Installed NetExec version
nxc smb --help  # SMB module options
nxc ldap --help  # LDAP module options
nxc smb <DC_FQDN> -u <USER> -p '<PASSWORD>' --shares  # Readable share inventory with the supplied lab account
nxc ldap <DC_FQDN> -u <USER> -p '<PASSWORD>' --users  # Directory user inventory with the supplied lab account
```

Treat the output as inventory. It does not prove that a share's files were read, a credential works on another service, or an account has administrator rights.

**Fallback tools by task**

| Task | First choice | Fallback |
| --- | --- | --- |
| SMB host and share inventory | `nxc smb` | `smbclient`, Windows `net view` |
| LDAP object inventory | `nxc ldap` | `ldapsearch`, PowerView |
| Kerberos ticket and clock review | Windows `klist` | `Get-WinEvent`, `w32tm` |
| AD relationship graph | BloodHound with approved collection | Manual LDAP queries and the identity ledger |
| Azure resources and roles | Azure CLI `az` | Az PowerShell |
| Name-resolution and SMB event review | Event logs and approved passive analysis | Responder analysis mode |

Use NetExec for SMB/LDAP inventory. Use the specialized notes and references for ticket review, certificates, ACL interpretation, event analysis and Azure. Avoid putting passwords directly on a command line in shared transcripts.

[[OSCP/06-Active-Directory/07-Kerberos-Study-Notes|Kerberos study notes]] · [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication|Domain privileges]] · [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID|Azure and Entra ID]]

[[OSCP/README|Main guide]] · [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration]] · [[OSCP/Reference/Active-Directory|AD commands]]

Technique companions: [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse|AD identity and ACL abuse]] and [[OSCP/06-Active-Directory/03-Kerberos-Certificates-and-Delegation|Kerberos, certificates, and delegation]]. Worked examples: [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]], [[Writeups/HTB-Machines/Logging-Writeup|Logging]], and [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]].

## CLI examples and manuals

| Review                   | CLI example                                                                         | Microsoft Learn                                                                                                                                                                                                                                                                                        |
|--------------------------|-------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Kerberos cache and clock | [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Local ticket checks|Command Prompt]]                  | [klist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist) · [Windows Time](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-for-traceability)                                                                       |
| Ticket requests          | [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos event review|PowerShell on an exported log]] | [4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) · [4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) · [4771](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771) |
| Directory access         | [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Directory audit review|PowerShell on an exported log]]        | [4662](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)                                                                                   |
| Tenant and VM inventory  | [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Infrastructure and VM administration|Azure CLI]]             | [az account show](https://learn.microsoft.com/en-us/cli/azure/account#az-account-show) · [az vm list](https://learn.microsoft.com/en-us/cli/azure/vm#az-vm-list)                                                                                                                                       |
| My subscription roles    | [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#My subscription roles|Azure CLI in Bash]]                    | [Signed-in user](https://learn.microsoft.com/en-us/cli/azure/ad/signed-in-user#az-ad-signed-in-user-show) · [Role assignments](https://learn.microsoft.com/en-us/cli/azure/role/assignment#az-role-assignment-list)                                                                                    |

For each check, record the host or tenant, identity, time and result in the [[#Identity ledger|identity ledger]]. Keep tokens, passwords and ticket files out of the shared report.

## Study topics

1. [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos authentication]] — ticket types, preauthentication, delegation and service identity.
2. [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Golden Ticket|Golden Ticket]] and [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Silver Ticket|Silver Ticket]] — key scope and recovery considerations.
3. [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Domain privilege escalation|Domain privileges]] and [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#DCSync and DCShadow|replication]] — delegated access and audit evidence.
4. [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure password attacks|Entra sign-ins]] and [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#OpenID Connect and OAuth 2.0|OpenID Connect]] — authentication results and token purposes.
5. [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure permissions|Azure permissions]] and [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#VM Run Command|VM activity]] — distinguish the operator, workload identity and guest account.
6. [[OSCP/07-Pivoting/README#Tunnel exposure and cleanup|Tunnel exposure and cleanup]] — document public endpoints and verify closure.

[[OSCP/06-Active-Directory/01-AD-Enumeration#NetExec inventory|Start with the NetExec inventory examples]].

## Establish domain context

1. Record domain, DC IP/FQDN, DNS resolver, provided identity, and reachable subnets.
2. Check name resolution and clock differences before troubleshooting Kerberos credentials.
3. Validate the supplied/discovered account against a relevant service. Distinguish successful authentication from permission to execute remotely.
4. Enumerate accessible shares, users, groups, computers, SPNs, trusts, and object permissions.
5. Record password policy before any repeated authentication attempts. Prefer clues and offline analysis to broad guessing.

## Choose the next identity transition

| Evidence                                | Follow-up                                                                                  |
|-----------------------------------------|--------------------------------------------------------------------------------------------|
| Readable share/configuration/backup     | Extract relevant account names and credential clues; record their source                   |
| Account without preauthentication       | Validate the account property before AS-REP work                                           |
| Service account/SPN                     | Assess ticket request and offline cracking path                                            |
| Group membership or object ACL edge     | Verify source principal, destination object, right, inheritance, and required conditions   |
| Delegation or certificate configuration | Confirm the exact configuration and tool/version requirements before using a lab technique |
| Local administrative rights             | Review credentials and access exposed on that host; update the identity table              |
| New credential, hash, or ticket         | Determine its identity, scope, validity, and reachable services                            |

BloodHound is a map of collected data. Confirm important edges with current directory information. A graph path is a hypothesis until each prerequisite and identity transition succeeds.

## Identity ledger

| Identity    | Material / private evidence path | Source | Validated service | Effective rights | Next test |
|-------------|----------------------------------|--------|-------------------|------------------|-----------|
| DOMAIN\user |                                  |        |                   |                  |           |

After each transition, recheck shares, group membership, remote logon rights, and reachable hosts. Preserve exact commands, required environment variables, ticket files used, and the identity that ran each command.

If the next host is unreachable, go to [[OSCP/07-Pivoting/README|pivoting]]. If a credential fails, separate DNS, clock, account format, authentication type, permissions, and transport before discarding it.

## Interpreting identity evidence

| Observation                           | What to record                                                                                                                                                                                     |
|---------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| A ticket exists but access was denied | Distinguish the [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|TGT and service ticket]]. Record the requested service and the authorization error separately.                                     |
| An account has an SPN                 | Record the service identity. An SPN alone does not establish a [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberoasting|weak service password]].                                                                |
| A user has delegated permissions      | Record the object, inherited rights and scope. Distinguish [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Domain privilege escalation|object control]] from [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#DCSync and DCShadow|replication rights]]. |
| The same username appears in Azure    | Verify the [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Directory roles|tenant identity]] and [[OSCP/06-Active-Directory/06-Azure-and-Entra-ID#Azure permissions|resource role]] separately.                                                       |
