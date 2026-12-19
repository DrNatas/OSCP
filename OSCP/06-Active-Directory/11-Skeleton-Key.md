---
title: Skeleton key
description: Think of a master key that opens several locks while each original key
  still works.
tags:
  - pentest
  - active-directory
  - domain-dominance
  - persistence
  - mimikatz
  - kerberos
  - oscp
topic: Domain Dominance
---

# Skeleton key

> [!note] Phase
> **Domain Dominance** — Skeleton Key is a persistence technique that changes how a compromised domain controller (DC) verifies passwords. Users can continue signing in with their usual passwords while the DC also accepts an unauthorized alternative.

## Key idea

Think of a master key that opens several locks while each original key still works. The Mimikatz implementation changes how the Local Security Authority Subsystem Service (LSASS) checks passwords in memory on a DC. The password stored for each user stays the same. That explains why users might notice nothing and why a password reset alone cannot restore trust in the controller.

## How it works

1. **Normal sign-in.** In password-based Kerberos preauthentication, the client typically sends an encrypted timestamp in its authentication request (`AS-REQ`). The Key Distribution Center (KDC) checks this proof before issuing a ticket-granting ticket (TGT).
2. **Compromised sign-in.** The altered authentication code can accept an alternate password for the requested identity. If the Kerberos request succeeds, the DC itself issues the TGT.
3. **Resource access.** The user can then appear in other systems’ logs under the impersonated identity. Each destination still applies its own authorization checks.

> [!note] RC4 and NTLM
> [Joint guidance on AD compromises](https://www.cyber.gov.au/publication/detecting-and-mitigating-active-directory-compromises) documents Skeleton Key affecting both Kerberos and NTLM. An unexpected shift to weaker encryption warrants investigation, but RC4 use alone does not establish compromise.

## Scope and lifetime

- **One DC can affect many systems.** A member server may accept an identity authenticated by the affected DC even when the member server itself is healthy.
- **Results can vary across DCs.** Directory replication does not copy a change to process memory. [Windows DC Locator](https://learn.microsoft.com/en-us/windows/win32/ad/directory-service-functions) considers site information and caches controller selections. Record which DC handled each sign-in.

> [!warning] A reboot clears the in-memory patch
> The [original Skeleton Key samples](https://www.sophos.com/en-us/research/skeleton-key-malware-analysis) lost their changes when the affected DC restarted. The technique provides continued access while the patch is active. A restart alone leaves open how the DC was compromised and whether other access remains.

## Skeleton key vs. forged tickets

| Technique | What changes? | What should defenders examine? |
| --- | --- | --- |
| Skeleton Key | The DC’s authentication code accepts an unauthorized password. | LSASS integrity and sign-in patterns on each DC. |
| [[OSCP/06-Active-Directory/08-Golden-Ticket|Golden Ticket]] | A forged TGT misrepresents an identity to the KDC. | TGT issuance and service ticket requests across DCs. |
| [[OSCP/06-Active-Directory/09-Silver-Ticket|Silver Ticket]] | A forged service ticket misrepresents an identity to a service. | Service ticket requests and logons on the destination server. |

## Review the evidence

Suppose a user reports unexpected file access but can still sign in normally. A successful TGT request on the DC is consistent with both ordinary authentication and a compromised password check. It cannot tell you which password the DC accepted.

- Match the account, source address and timestamp across [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos event review|Kerberos events]] and destination logons.
- Compare the client’s usual encryption behavior with any [Defender for Identity downgrade alerts](https://learn.microsoft.com/en-us/defender-for-identity/alerts-mdi-classic). Check for legitimate legacy applications.
- Review endpoint alerts for unexpected access to LSASS or changes to its memory on the DC that handled the request.
- Coordinate containment with the AD response team. Preserve volatile evidence before restarting when feasible, and assess other controllers for signs of compromise.

## CLI — review recorded access to LSASS

Use Windows PowerShell in the folder containing the DC’s exported Sysmon Operational log, saved as `DC-Sysmon.evtx`. This check requires [Sysmon ProcessAccess events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) to have been collected during the incident.

```powershell
$log = (Resolve-Path -LiteralPath '.\DC-Sysmon.evtx' -ErrorAction Stop).Path
Get-WinEvent -FilterHashtable @{Path=$log; Id=10} | ForEach-Object {
    $fields = @{}
    foreach ($item in ([xml]$_.ToXml()).Event.EventData.Data) {
        $fields[$item.Name] = $item.InnerText
    }
    if ($fields.TargetImage -like '*\lsass.exe') {
        [pscustomobject]@{
            Time = $_.TimeCreated
            HostName = $_.MachineName
            Source = $fields.SourceImage
            Access = $fields.GrantedAccess
            RecordId = $_.RecordId
        }
    }
} | Select-Object -First 20 | Format-List
```

Compare the source executable and time with the DC’s expected security software and maintenance activity. Event 10 records process access. It cannot show on its own whether a process changed authentication code.

## See also

- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos protocol]]
- [[OSCP/06-Active-Directory/08-Golden-Ticket#Domain dominance and AD persistence|Domain dominance and AD persistence]]
- [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit backups]]
