---
title: Active Directory identity and ACL abuse
description: Turn directory permissions and identity data into validated account transitions
tags:
  - oscp
  - techniques
  - active-directory
  - acl
  - identity
---

# Active Directory identity and ACL abuse

> **Tool choice.** NetExec is the first choice for SMB/LDAP inventory. Use BloodHound and directory-specific tools for relationship and ACL analysis, with manual LDAP queries as fallback.

## Core model

Treat every BloodHound edge as a hypothesis. The useful chain is:

```text
NXC quick reference: nxc ldap --help
source principal → exact right → destination object → required condition → next identity/access
```

Record domain, DC, DNS, clock difference, account format, authentication type, and the service used to validate each transition.

## Workflow

1. Collect users, groups, computers, SPNs, trusts, shares, sessions, delegation, certificate templates, and object ACLs.
2. Build an identity ledger: material, source, validated service, effective rights, and next test.
3. Recheck important edges with current directory data. Confirm inheritance, object type, required privileges, and whether the destination is reachable.
4. After every transition, enumerate again as the new identity. Group membership, remote logon rights, shares, and object permissions may change.
5. Avoid broad password guessing; read policy and prefer discovered clues, offline cracking, or narrowly justified tests.

## Reusable ACL patterns

| Right or condition                                     | Technique direction                                                                                                |
|--------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------|
| `GenericWrite` on a user/computer                      | Shadow Credentials, attribute modification, or other account-specific abuse; confirm the target and rollback state |
| `AddSelf` to a group                                   | Add the source account, then re-enumerate rights inherited from the group                                          |
| `ForceChangePassword` / password write                 | Reset only when authorized; validate the destination account and logon path                                        |
| Write access to Deleted Objects or a tombstone         | Reanimate the object, then validate its password and enabled state                                                 |
| Create-child plus a writable service account/dMSA path | Confirm domain/server prerequisites before any delegated-account technique                                         |
| Machine account or DNS record write                    | Consider relay, RBCD, or name-resolution redirection only after proving the exact rights                           |

Use [[OSCP/06-Active-Directory/01-AD-Enumeration|AD enumeration]] and [[OSCP/Reference/Active-Directory|AD command reference]] for collection and syntax.

## HTB examples

- [[Writeups/HTB-Machines/Logging-Writeup|Logging]]: `GenericWrite` on `msa_health$` enabled Shadow Credentials; Protected Users forced Kerberos instead of NTLM.
- [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]: `AddSelf` to `IT_SUPPORT` combined with `ForceChangePassword` on `monitoring_svc`.
- [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]]: write access to Deleted Objects reanimated a user, then a known password was tested narrowly against the restored account.
- [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]]: machine-account and delegation rights were chained into access to another host.

## CLI — review directory permission changes

Open Windows PowerShell in the folder containing an exported domain controller Security log named `DC-Security.evtx`. This query selects changes to the security descriptor, which includes the owner and access control lists.

```powershell
$log = (Resolve-Path -LiteralPath '.\DC-Security.evtx' -ErrorAction Stop).Path
$query = "*[System[EventID=5136] and EventData[Data[@Name='AttributeLDAPDisplayName']='nTSecurityDescriptor']]"
Get-WinEvent -Path $log -FilterXPath $query -MaxEvents 20 |
    Format-List TimeCreated, MachineName, RecordId, Message
```

In [event 5136](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136), compare the subject account, object DN and operation type. Use the correlation ID to pair deleted and added values where available. A descriptor change can affect ownership or auditing, so confirm which rights changed before reporting new access. Missing records can reflect the audit configuration or export window.

## Evidence checklist

- [ ] Source identity and authentication method.
- [ ] Exact right and target distinguished name.
- [ ] Required group, privilege, protocol, clock, or signing condition.
- [ ] Resulting identity or ticket validated on a specific service.
- [ ] Original attribute/ACL state recorded for cleanup.
