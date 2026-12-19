---
title: LLMNR/NBT-NS poisoning - remediation and detection
description: Defensive guidance for disabling LLMNR/NBT-NS and detecting poisoning attacks
tags: [htb-academy, active-directory, llmnr, nbt-ns, defense, detection]
---

# LLMNR/NBT-NS poisoning - remediation and detection

MITRE ATT&CK: [T1557.001](https://attack.mitre.org/techniques/T1557/001) - *Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay*.

Attack technique note: [[04-Name-Resolution-Poisoning]].

> [!warning] Test before rolling out
> Disabling LLMNR and NBT-NS is a significant environment change. Recommend it to clients, but make clear they should test heavily first - disabling both protocols can break name resolution for hosts that depend on them.

## Remediation

### Disable LLMNR (Group Policy)

`Computer Configuration -> Administrative Templates -> Network -> DNS Client`, then enable **Turn OFF Multicast Name Resolution**.

![[Pasted image 20261213023323.png]]

### Disable NBT-NS (per host)

NBT-NS cannot be disabled directly via GPO - it is set locally on each host:

`Control Panel -> Network and Sharing Center -> Change adapter settings -> (right-click adapter) Properties -> Internet Protocol Version 4 (TCP/IPv4) -> Properties -> Advanced -> WINS tab -> Disable NetBIOS over TCP/IP`.

![[Pasted image 20261213023342.png]]

### Disable NBT-NS at scale (startup script)

Push the registry change through a GPO startup script. `Computer Configuration -> Windows Settings -> Scripts (Startup/Shutdown) -> Startup`:

```powershell
$regkey = "HKLM:SYSTEM\CurrentControlSet\services\NetBT\Parameters\Interfaces"
Get-ChildItem $regkey | foreach { Set-ItemProperty -Path "$regkey\$($_.pschildname)" -Name NetbiosOptions -Value 2 -Verbose }
```

In the Local Group Policy Editor: double-click **Startup**, choose the **PowerShell Scripts** tab, set *For this GPO, run scripts in the following order* to **Run Windows PowerShell scripts first**, then **Add** the script. Reboot or restart the network adapter to apply.

![[Pasted image 20261213023417.png]]

To push domain-wide, create a GPO in `Group Policy Management` on the Domain Controller, host the script on the SYSVOL scripts folder, and call it by UNC path:

```text
\\inlanefreight.local\SYSVOL\INLANEFREIGHT.LOCAL\scripts
```

Once the GPO is linked to the target OUs and those hosts reboot, the script runs and disables NBT-NS - provided the script still exists on SYSVOL and is reachable over the network.

![[Pasted image 20261213023436.png]]

### Other mitigations

- Filter network traffic to block LLMNR/NetBIOS.
- Enable **SMB signing** to prevent NTLM relay attacks.
- Use network IDS/IPS to detect and block poisoning activity.
- Segment the network to isolate hosts that genuinely require LLMNR/NetBIOS.

## Detection

Disabling LLMNR and NetBIOS is not always possible, so detection matters too.

- **Bait requests** - inject LLMNR/NBT-NS queries for non-existent hosts across subnets and alert on any answer, which indicates an attacker spoofing name resolution. See this [Praetorian blog post](https://www.praetorian.com/blog/a-simple-and-effective-way-to-detect-broadcast-name-resolution-poisoning-bnrp/).
- **Port monitoring** - watch for traffic on UDP 5355 and UDP 137.
- **Event IDs** - monitor [4697](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697) and [7045](https://www.manageengine.com/products/active-directory-audit/kb/system-events/event-id-7045.html).
- **Registry** - monitor `HKLM\Software\Policies\Microsoft\Windows NT\DNSClient` for changes to the `EnableMulticast` DWORD. A value of `0` means LLMNR is disabled.
