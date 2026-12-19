---
title: Domain privileges and replication
description: Use BloodHound relationships to distinguish broad object control (GenericAll)
  from permission to change an ACL (WriteDACL).
tags:
  - oscp
  - academy
  - active-directory
  - privesc
  - persistence
---

# Domain privileges and replication

> **Tool choice.** Use NetExec for initial SMB/LDAP inventory. Validate replication rights with directory audit records and approved directory tools.

[[OSCP/06-Active-Directory/README|Active Directory]] · [[OSCP/Reference/00-Study-Topics|Study topics]]

## Domain privilege escalation

Use BloodHound relationships to distinguish broad object control (GenericAll) from permission to change an ACL (WriteDACL). Review delegation, GPO ownership, local administrator password reuse and access to LAPS passwords.

## Domain control

Protect the directory database (ntds.dit), backups and krbtgt key. Include privileged sessions, group membership changes and persistent policy changes in incident reviews.

## DCSync and DCShadow

[[OSCP/06-Active-Directory/12-DCSync|DCSync]] misuses directory replication rights to read secrets through MS-DRSR. Review delegated rights as well as administrators. Compare sources with approved controllers and synchronization systems. Investigate unexpected workstation requests.

[[OSCP/06-Active-Directory/13-DCShadow|DCShadow]] introduces unauthorized directory changes through a rogue replication source. Check for unexpected controller registrations and verify which changes reached legitimate controllers.

## Directory audit review

Use Windows PowerShell with the same [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos event review|exported DC Security log]]. This example runs independently and returns metadata for the latest 20 matching records.

```powershell
# NXC quick reference: nxc ldap --help
Get-WinEvent -FilterHashtable @{Path='.\DC-Security.evtx'; Id=4662} -MaxEvents 20 | Select-Object TimeCreated, MachineName, RecordId  # Directory access audit records
```

**Event 4662 covers many directory operations.** The machine name identifies the system that logged the event. To establish the source, correlate the subject logon ID with a matching logon event on that DC, when available.

1. Review the subject, object, access type and properties in the original event. Determine whether the operation involved replication rights.
2. Compare the account and source with the approved inventory of domain controllers and synchronization services. Record the relevant delegation or exception.
3. If the source is unexpected, preserve the event record IDs, timestamps and corroborating logs for investigation. A single event does not prove that secrets were extracted.

An empty export can reflect missing audit policy, object auditing or retention. Keep missing evidence separate from a confirmed absence of activity.

## Related

- [[OSCP/06-Active-Directory/02-AD-Identity-and-ACL-Abuse]]
