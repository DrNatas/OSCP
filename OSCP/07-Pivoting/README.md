---
title: 7. Pivoting
description: A pivot changes how traffic reaches a destination.
tags:
  - oscp
  - pivoting
  - phase-guide
---

# 7. Pivoting

[[OSCP/README|Main guide]] · [[OSCP/Reference/Pivoting|Tunnel commands]] · [[OSCP/Reference/Lateral-Movement|Remote execution commands]]

[[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement|Study note]] · [[#CLI examples and manuals|CLI examples and manuals]] · [[#Tunnel exposure and cleanup|Tunnel cleanup]] · [[OSCP/08-Evidence-and-Reporting/README|Reporting]]

A **pivot** changes how traffic reaches a destination. **Lateral movement** involves access to another system. Record the route, the identity accepted by the destination and the action that succeeded as separate observations.

## Topics

1. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Windows session evidence|Windows sessions]] — distinguish the current account, SMB connections and WinRM sessions.
2. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Linux session evidence|Linux sessions]] — separate local network state from access confirmed on a second host.
3. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Impacket and Windows activity|Impacket and Windows activity]] — identify the mechanism supported by destination logs.
4. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Antivirus and AMSI|Antivirus and AMSI]] — distinguish content inspection from a detection or block.
5. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Application control|Application control]] — interpret AppLocker and App Control events for signed programs.
6. [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Reporting a host transition|Reporting a host transition]] — connect the observed access to business impact, remediation and a retest.

## CLI examples and manuals

| CLI examples                                                                        | Tool manuals                                                                                                                                                                                                                                      |
|-------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Windows session evidence|Command Prompt]]      | [net use](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/gg651155%28v%3Dws.11%29) · [sc.exe query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-query) |
| [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Windows session evidence|PowerShell sessions]] | [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection) · [Get-PSSession](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/get-pssession)                                |
| [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Linux session evidence|Linux network state]]   | [ip](https://man7.org/linux/man-pages/man8/ip.8.html) · [ss](https://man7.org/linux/man-pages/man8/ss.8.html)                                                                                                                                     |
| [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Local event review|Windows event logs]]        | [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)                                                                                                                                 |

## Pivoting workflow

Worked example — [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]].

1. List interfaces, routes, local listeners, and discovered internal names on the foothold.
2. Record which internal destination the foothold can reach and whether the destination is in the exercise scope.
3. Choose a local forward for one service, SOCKS for compatible TCP tools, or a routed tunnel for broader access.
4. Start the tunnel and confirm one known service before expanding enumeration.
5. Add the internal host to the target tracker; repeat service enumeration using the working route.

| Method                     | Practical checks                                                                                          |
|----------------------------|-----------------------------------------------------------------------------------------------------------|
| SSH local forwarding       | Listener address/port is local to the machine running SSH; the destination is reached from the SSH server |
| SSH dynamic / Chisel SOCKS | Proxy configuration points to the actual local SOCKS listener; the client supports the proxy              |
| Ligolo                     | Correct agent session, interface, route, and target subnet; avoid conflicting local/VPN routes            |
| Callback forwarding        | The internal target can reach the callback address; forward the listener separately if needed             |

For ordinary SOCKS/proxychains scans, use TCP connect mode, disable host discovery and local name resolution when appropriate, and start with a narrow port list. Raw SYN packets and UDP do not follow a normal TCP SOCKS proxy.

Record both ends of each tunnel, process/session names, routes added, and cleanup commands. Tunnel failure, destination filtering, and application authentication failure need different fixes.

## Tunnel exposure and cleanup

For a [[OSCP/07-Pivoting/ngrok|public tunnel]], record the public endpoint, local service, access restrictions and teardown time. Verify the endpoint is closed before finishing the lab.

Before closing the exercise, compare the final routes and listeners with the baseline. Record the owner and status of any change that remains. Attach the [[OSCP/07-Pivoting/08-Pivoting-and-Lateral-Movement#Reporting a host transition|host transition record]] to the finding.
