---
title: Lab 5.3 — golden ticket
description: Domain dominance means having enough control over Active Directory (AD)
  to change who can sign in or what they can access across the domain.
tags:
  - oscp
  - pentest
  - active-directory
  - domain-dominance
  - kerberos
  - persistence
  - golden-ticket
  - mimikatz
topic: Domain Dominance
---

# Lab 5.3 — golden ticket

> [!info] Definition
> A **Golden Ticket** is a forged Kerberos ticket-granting ticket (TGT). A compromised domain `krbtgt` key can make false identity and group claims appear authentic to the Key Distribution Center (KDC).

## Domain dominance and AD persistence

**Domain dominance** means having enough control over Active Directory (AD) to change who can sign in or what they can access across the domain. **Persistence** means retaining a way back after the original session ends or an administrator resets a compromised password.

The domain’s `krbtgt` account protects TGTs for users throughout the domain. Resetting one user’s password leaves that shared trust in place. A forged identity can have broad privileges, but each resource still applies its own access rules.

> [!note] Name and history
> The name alludes to the ticket into Willy Wonka’s chocolate factory. Skip Duckwall and Benjamin Delpy presented *Abusing Microsoft Kerberos* at [Black Hat USA 2014](https://blackhat.com/us-14/archives.html).

## How Kerberos works in the lab

| Exchange | Normal sign-in and file access | What changes with a Golden Ticket? |
| --- | --- | --- |
| [AS-REQ / AS-REP](https://learn.microsoft.com/en-us/windows/win32/secauthn/authentication-service-exchange) | The client authenticates to a KDC in `hiboxy.com` and receives a TGT. | The KDC never issued the forged TGT, so there is no corresponding initial exchange for that ticket. |
| TGS-REQ / TGS-REP | The client presents its TGT to the KDC and requests a service ticket for `file01.hiboxy.com`. | If the KDC accepts the forged TGT, it can issue a genuine service ticket based on false claims. |
| AP-REQ | The client presents the service ticket to the file server. | The server sees a KDC-issued service ticket and checks permissions. Its logon records alone may look ordinary. |

## Reading a TGT

The [Privilege Attribute Certificate (PAC)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/c38cc307-f3e6-4ed4-8c81-dc550d96223c) carries authorization data, including group memberships. Integrity checks help the KDC detect tampering. When the key protecting that trust is exposed, a successful check alone cannot establish that the claims reflect the user’s actual privileges.

| Field | Illustrative lab value | What it means |
| --- | --- | --- |
| Client | `erik@HIBOXY.COM` | The identity the ticket represents. |
| Service | `krbtgt/HIBOXY.COM` | The ticket is for the domain’s ticket-granting service. |
| Start / end | 5 Dec 2022, 07:12–17:12 UTC | The ticket has a ten-hour validity window. |
| Renew until | 12 Dec 2022, 07:12 UTC | A renewable ticket can be renewed up to this deadline. The original ticket still expires at 17:12 on 5 December. |
| PAC | User SID and group memberships | Compare the claimed security identifier (SID) and groups with directory records from the time of issuance. |

> [!important] Lifetime and renewal
> Microsoft documents a default [TGT lifetime of 10 hours](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket) and a [renewal window of 7 days](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket-renewal). Compare observations with the domain’s effective policy. A ten-year lifetime is neither a Kerberos default nor a defining feature of a Golden Ticket.

**Why access can persist.** A TGT expires. Exposure of the key can outlast any single ticket, so waiting for a ticket to expire does not resolve the compromise.

## Golden ticket vs. silver ticket

| Question | Golden Ticket | [[OSCP/06-Active-Directory/09-Silver-Ticket|Silver Ticket]] |
| --- | --- | --- |
| Which ticket is forged? | A ticket-granting ticket (TGT) | A service ticket |
| Whose key is compromised? | The domain’s `krbtgt` account | The service or computer account that protects the service ticket |
| Who receives the forged ticket? | The KDC, when a client requests a service ticket | The destination service, when a client connects |
| What is the potential scope? | Multiple services across the domain | Services that accept tickets protected by the exposed key |
| What should investigators compare? | TGT issuance (4768) and service ticket requests (4769) | Service ticket requests (4769) and activity on the destination server |

**Pass-the-ticket (PTT)** describes using an existing Kerberos ticket to authenticate. Golden and Silver describe which ticket was forged. A stolen, legitimately issued ticket can also be reused, so evidence of PTT alone cannot establish forgery.

## How the other techniques compare

| Technique | What it affects | What defenders should review |
| --- | --- | --- |
| [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit exposure]] | A copy of the AD database can expose password hashes and other secrets. | Unexpected database copies, backups and access to domain controllers. |
| Unauthorized domain admin account | A directory account retains privileged access through group membership. | Account creation and changes to Domain Admins, including nested groups. |
| [[OSCP/06-Active-Directory/11-Skeleton-Key|Skeleton Key]] | Malware alters authentication on an affected domain controller so it can accept an alternate password. | Domain controller integrity and unusual authentication behavior. |
| [[OSCP/06-Active-Directory/12-DCSync|DCSync]] | Abused replication rights can expose directory secrets. | Replication requests from unexpected hosts or accounts. |
| [[OSCP/06-Active-Directory/13-DCShadow|DCShadow]] | A rogue replication source introduces unauthorized changes into AD. | Unexpected domain controller registrations and changes to sensitive objects. |
| Golden Ticket | A forged TGT undermines trust in the identity and group claims that the KDC receives. | Ticket issuance across controllers and corresponding logons on the destination. |

**Study distinction.** DCSync reads directory data. DCShadow writes changes through replication. Copying `NTDS.dit` or abusing DCSync exposes credentials, but neither action by itself creates a permanent sign-in method.

## Review the lab evidence

Run this read-only check on the lab domain controller (`10.130.10.4`) in PowerShell with permission to read the Security log.

```powershell
$filter = @{
    LogName   = 'Security'
    Id        = 4768, 4769
    StartTime = (Get-Date).AddHours(-1)
}
Get-WinEvent -FilterHashtable $filter -Oldest |
    Format-List TimeCreated, Id, MachineName, Message
```

- [Event 4768](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768) records a TGT request. Check the account, client address and result code.
- [Event 4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) records a service ticket request. Match the account and client address, then check the service name and result code. Verify actual access in the file server’s logs.

> [!example] Why a missing 4768 is inconclusive
> DC01 issues a TGT at 09:30. At 10:15, the client uses that cached TGT to request a service ticket from DC02. A search of DC02 from 10:00 to 11:00 shows event 4769 without the original 4768. Both the time window and the choice of controller explain the gap.

Check earlier records, other controllers and audit coverage. Look for [additional warning signs](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic), such as ticket use beyond the domain’s allowed lifetime.

## Recovery

First contain the compromise and remove unauthorized access to domain controllers and replication rights. Otherwise, replacement keys could be exposed again. Writable domain controllers retain the current and previous `krbtgt` keys, which is why [Microsoft’s recovery guidance](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password) calls for two coordinated resets. Verify replication and allow for the domain’s configured ticket lifetimes between resets.

[[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos study notes]] · [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#DCSync and DCShadow|DCSync and DCShadow]]
