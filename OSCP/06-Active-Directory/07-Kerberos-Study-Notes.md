---
title: Kerberos and certificates
description: The domain controller’s Key Distribution Center (KDC) includes the Authentication
  Service (AS) and Ticket Granting Service (TGS).
tags:
  - oscp
  - academy
  - active-directory
  - kerberos
  - kerberoasting
  - persistence
  - adcs
  - certificates
---

# Kerberos and certificates

> **Tool choice.** Use NetExec for routine LDAP inventory. Use Windows ticket utilities and domain-controller event logs for Kerberos-specific verification.

[[OSCP/06-Active-Directory/README|Active Directory]] · [[OSCP/Reference/00-Study-Topics|Study topics]]

## Kerberos protocol

The domain controller’s Key Distribution Center (KDC) includes the Authentication Service (AS) and Ticket Granting Service (TGS). AS-REQ → AS-REP returns a TGT protected by the krbtgt key. TGS-REQ → TGS-REP uses the TGT to obtain a service ticket protected by the service key. The application can use group memberships in the Privilege Attribute Certificate (PAC) for authorization.

## Local ticket checks

Run in Command Prompt under the Windows logon session you are documenting.

```cmd
REM NXC quick reference: nxc ldap --help
klist                         & REM Cached Kerberos tickets for this logon session
w32tm /query /status /verbose & REM Local clock source and synchronization status
```

Read the client and server names together. A server entry such as `krbtgt/EXAMPLE.TEST` identifies a ticket-granting ticket. A server entry such as `cifs/files.example.test` identifies a service ticket. Record the expiry and time zone before comparing the cache with event logs.

**Example.** A cached CIFS ticket and a denied file read can coexist. Record the ticket and access denial separately. The cache alone cannot establish which authentication method the file server accepted.

## Kerberos event review

Use Windows PowerShell with an authorized export of the domain controller’s Security log named `DC-Security.evtx` in the current directory.

```powershell
# NXC quick reference: nxc ldap --help
$log = (Resolve-Path -LiteralPath '.\DC-Security.evtx' -ErrorAction Stop).Path  # Absolute path to the saved log
Get-WinEvent -FilterHashtable @{Path=$log; Id=4768,4769,4771} | Group-Object Id | Select-Object Name, Count  # Count records by event ID
```

| Event | What the DC recorded               | Interpretation                                    |
|-------|------------------------------------|---------------------------------------------------|
| 4768  | TGT request                        | Check the result code and client identity.        |
| 4769  | Service ticket request             | Check the requested service and result code.      |
| 4771  | Kerberos preauthentication failure | Review the failure code before assigning a cause. |

The counts cover only the exported time window. A single 4769 event does not establish Kerberoasting. A 4771 failure does not establish that an account is exempt from preauthentication. Check for missing audit coverage before interpreting absent events.

## AS-REP roasting, delegation and ticket reuse

AS-REP roasting concerns offline guessing when Kerberos preauthentication is disabled. Review exemptions. Delegation allows services to act for users. Check unconstrained delegation, allowed destinations for constrained delegation and trusted identities for resource-based delegation. Pass-the-ticket reuses existing tickets, making endpoint session protection important.

## Kerberoasting

An SPN identifies a service instance. Requesting its ticket generally requires less privilege than accessing the application. Weak service passwords are vulnerable to offline guessing. Review privileged accounts with long-lived passwords and prefer managed service accounts where supported.

## Golden ticket

A forged TGT involves the domain’s krbtgt key. The client normally still presents the TGT to a KDC for service tickets. Recovery includes removing persistent access and coordinating two krbtgt rotations with replication and ticket lifetime checks between them.

## Silver ticket

A forged service ticket involves a service key. Review all services sharing that identity. PAC validation can involve a domain controller. Compare service logons with ticket issuance records, accounting for cached tickets.

## Certificate services

> [!note] Stub
> Placeholder note. Capture the module's key concepts, commands, and a worked example here.

### Scope

Enumerating and abusing AD CS certificate templates (ESC1-ESC8 class issues) for escalation and persistence.

### To capture

- Core concept and when it applies
- Prerequisites (identity, access, tooling)
- Commands and syntax
- Detection and cleanup considerations
- Link to a worked HTB example

## Related

- [[OSCP/06-Active-Directory/03-Kerberos-Certificates-and-Delegation]]
