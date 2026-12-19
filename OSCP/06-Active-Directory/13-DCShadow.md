---
title: 'Becoming a domain controller: DCShadow'
description: AD relies on replication to keep directory objects consistent across
  controllers.
tags:
  - oscp
  - pentest
  - active-directory
  - domain-dominance
  - persistence
  - mimikatz
  - dcshadow
topic: Domain Dominance
---

# Becoming a domain controller: DCShadow

> [!info] Domain Dominance
> **DCShadow** abuses Active Directory (AD) replication to introduce unauthorized changes. A legitimate domain controller (DC) accepts an update from a rogue replication source. The change can remain in AD after the source disappears.

## How it works

AD relies on replication to keep directory objects consistent across controllers. With sufficient privileges, a compromised machine can temporarily appear to AD as a source of directory updates. A legitimate DC that accepts an update can then replicate it to other controllers.

The workstation’s temporary registration and the lifetime of the change are separate. Removing the registration leaves any accepted changes in place. For example, an unauthorized change to an account’s privileges could continue to grant access long after the workstation goes offline.

Benjamin Delpy and Vincent Le Toux introduced DCShadow at BlueHat IL in 2018 and presented the Mimikatz implementation at [Black Hat USA 2018](https://blackhat.com/us-18/briefings.html).

## DCSync vs. DCShadow

| Question | [[OSCP/06-Active-Directory/12-DCSync|DCSync]] | DCShadow |
| --- | --- | --- |
| What happens to the data? | A client requests sensitive data from a DC. | A DC accepts changes from an unauthorized source. |
| What is at risk? | Confidentiality of directory secrets. | Integrity of directory objects and permissions. |
| What should investigators establish? | Which identity requested data, from where and what it could read. | Which objects changed, where the updates originated and how far they replicated. |

## What the logs can show

> [!warning] An incomplete audit trail
> An investigator may find no ordinary edit event on the monitored DCs because the change originated elsewhere. Registration, replication and the resulting directory state can still provide evidence.

| Evidence | What to check |
| --- | --- |
| [Directory objects](https://attack.mitre.org/detectionstrategies/DET0276/) | Compare new or modified `server` and `nTDSDSA` objects in the Configuration partition with the approved DC inventory and maintenance records. |
| [Security events 4928 and 4929](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-detailed-directory-service-replication) | If detailed replication auditing was enabled, check when a DC added or removed a replication source for a directory partition. Review the operation’s outcome and the source identity. |
| [Defender for Identity alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic) | Correlate suspicious controller promotion or replication alerts with the host, account and time window. |
| Directory state | Compare sensitive attributes and permissions with a trusted baseline. Review replication metadata for the originating controller, change time and version. |

> [!example] A short-lived replication source
> A DC records a new replication source at 09:12 and its removal at 09:15. An account now has unexpected privileges. The timing warrants investigation, but the two events alone cannot establish which attributes changed. Check the account’s replication metadata and any approved maintenance before attributing the change to that source.

## CLI — build a replication timeline

In Windows PowerShell, open the folder containing the DC’s exported Security log, saved as `DC-Security.evtx`. This query reads the recorded source changes in chronological order.

```powershell
$log = (Resolve-Path -LiteralPath '.\DC-Security.evtx' -ErrorAction Stop).Path
Get-WinEvent -FilterHashtable @{Path=$log; Id=4928,4929,4930} -Oldest |
    Format-List TimeCreated, MachineName, Id, RecordId, Message
```

Compare the source and directory partition across events **4928** (added), **4929** (removed) and **4930** (modified). Check the outcome and compare the times with approved maintenance. If there are no matches, verify that detailed replication auditing was enabled and that the export covers the incident.

## Response

Preserve the audit records and replication metadata. Contain the suspected host and investigate the privileged identity involved. Work with the AD team to restore verified values on affected objects, then confirm that the corrections have replicated across controllers.

## See also

- [[OSCP/06-Active-Directory/05-Domain-Privileges-and-Replication#DCSync and DCShadow|Domain privileges and replication]]
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos event review|Kerberos event review]]
- [[OSCP/06-Active-Directory/08-Golden-Ticket#Domain dominance and AD persistence|Golden Ticket and domain persistence]]
