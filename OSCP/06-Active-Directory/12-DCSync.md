---
title: 'Replicating the domain: DCSync'
description: When an administrator creates a user on one domain controller (DC), other
  DCs learn about the account through replication.
tags:
  - oscp
  - pentest
  - active-directory
  - domain-dominance
  - credential-access
  - mimikatz
  - dcsync
topic: Domain Dominance
---

# Replicating the domain: DCSync

> [!info] Domain Dominance
> **DCSync** abuses Active Directory replication to obtain sensitive directory data, including password hashes. The key question for defenders is which identity requested the data and whether that identity was authorized to do so from that host.

## How replication works

When an administrator creates a user on one domain controller (DC), other DCs learn about the account through replication. The [Directory Replication Service Remote Protocol (MS-DRSR)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/06205d97-30da-4fdc-a276-3fd831b272e0) lets controllers exchange directory changes.

In a DCSync incident, a client such as Mimikatz acts as a replication partner. The DC checks the requesting identity’s permissions. An account can hold sensitive replication rights through delegation or group membership, so a review limited to Domain Admins can miss the exposure.

## What could be exposed?

Replication can expose current password hashes and retained password history. A request may concern one account or many. Evidence of access to one account leaves the scope of any additional exposure unresolved.

| Incident | What happened | Where to look first |
| --- | --- | --- |
| DCSync | A client requested directory data through replication. | DC security logs, replication traffic and the requesting host. |
| [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit backup exposure]] | Someone gained access to a stored copy of the directory. | Backup contents, effective permissions and read or export logs. |
| [[OSCP/06-Active-Directory/13-DCShadow|DCShadow]] | An unauthorized replication source introduced directory changes. | Controller registrations and changes to sensitive directory objects. |

> [!warning] Potential domain-wide impact
> If the affected accounts include `krbtgt`, trust in Kerberos ticket-granting tickets is at risk. See [[OSCP/06-Active-Directory/08-Golden-Ticket#Recovery|Golden Ticket recovery]] for why key rotation requires coordination across DCs.

## Detection and investigation

An unexpected replication request from a workstation deserves prompt investigation. Some non-DC systems legitimately use this protocol. For example, [Microsoft Entra Connect](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-password-hash-synchronization) uses MS-DRSR for password hash synchronization.

1. **Identify the operation.** Review [event 4662](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662) on the DC. Check the subject, object, access type, properties and outcome. This event covers many directory operations and depends on the relevant audit settings.
2. **Trace the source.** When available, match the 4662 subject logon ID to the new logon ID in event 4624 on the same DC. Check the source address against network and endpoint records. The computer that logged 4662 is the DC.
3. **Verify the account and host together.** Compare both with the inventory of approved controllers and synchronization services. Check for recent changes to delegated permissions or group membership.
4. **Document the limits of the evidence.** Record the time window, affected identities, event record IDs and any gaps in coverage. A replication audit event alone cannot tell you every secret returned.

> [!example] Same account, different host
> A synchronization account normally requests changes from the designated identity server. Today the same account appears in a replication event tied to a finance workstation. Check whether the server moved or the address was reassigned. If neither explains the change, investigate possible misuse of the account even though its replication rights are legitimate.

## CLI — match directory access to a logon

Open Windows PowerShell beside a single DC’s exported Security log, saved as `DC-Security.evtx`. Use a time window that includes the start of the session. First review the latest directory access records.

```powershell
$log = (Resolve-Path -LiteralPath '.\DC-Security.evtx' -ErrorAction Stop).Path
Get-WinEvent -FilterHashtable @{Path=$log; Id=4662} -MaxEvents 20 |
    Format-List TimeCreated, MachineName, RecordId, Message
```

Choose a replication-related record and copy its **Subject → Logon ID**. In the same PowerShell window, run the next block and paste the ID exactly as displayed in the event XML, including `0x`.

```powershell
$logonId = Read-Host 'Subject logon ID from event 4662'
if ($logonId -notmatch '^0x[0-9a-f]+$') { throw 'Expected a hexadecimal logon ID' }
$query = "*[System[EventID=4624] and EventData[Data[@Name='TargetLogonId']='$logonId']]"
Get-WinEvent -Path $log -FilterXPath $query |
    Format-List TimeCreated, MachineName, RecordId, Message
```

In the matching 4624, check **New Logon** and **Source Network Address**. Keep the comparison on the same DC within one boot period because logon IDs can be reused after restart. If the source is blank, consult network records before attributing the request to a host.

## Response

Preserve the relevant logs, contain the suspected source and remove unauthorized replication access. Assess the exposure window before coordinating credential resets. Verify that legitimate synchronization still works and monitor for renewed requests from unexpected hosts.

## See also

- [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#Directory audit review|Directory audit review and PowerShell example]]
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos protocol]]
- [Detecting and mitigating Active Directory compromises](https://www.cyber.gov.au/publication/detecting-and-mitigating-active-directory-compromises)
