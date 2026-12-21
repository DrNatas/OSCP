---
title: Mapping listening ports to processes on Windows
description: Map live TCP and UDP listeners to their owning process and service, interpret local
  bindings, and verify network reachability.
tags:
  - oscp
  - windows
  - enumeration
  - networking
  - services
  - privilege-escalation
---

# Mapping listening ports to processes on Windows

Use this workflow when remote enumeration finds a Windows service of interest or when you have authorized local access to inspect listeners. A remote port scan cannot reveal the owning PID; run these process and socket checks on the Windows host. Trace PID → process → service, then verify remote reachability separately.

- Start from the **owning PID**, then resolve PID → process image → Windows service.
- Record the **local address** with the port; the same port can have different listeners on loopback and network interfaces.
- Test reachability from an authorized remote vantage. A local listener or wildcard bind alone does not prove that a firewall or route permits access.

---

## Filtering connections by PID

Use the PID from `netstat -ano` or another local process listing. Replace the example PID with the value observed on the current host.

**PowerShell (preferred):**

```powershell
$ownerPid = 1876 # Replace with the PID observed on this host.

Get-NetTCPConnection -OwningProcess $ownerPid -State Listen |
  Select-Object LocalAddress,LocalPort | Sort-Object LocalPort

Get-NetUDPEndpoint -OwningProcess $ownerPid -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort | Sort-Object LocalPort
```

`Get-NetTCPConnection` filters TCP connections by the owning PID and supports the `Listen` state. `Get-NetUDPEndpoint` filters UDP endpoints by PID. See Microsoft Learn for [Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection) and [Get-NetUDPEndpoint](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netudpendpoint).

**Fallback (cmd.exe):**

```cmd
netstat -ano | findstr /R /C:" 1876 *$"
```

The pattern matches `1876` at the end of each row, where `netstat -ano` prints the PID. Replace it with the target PID. An unanchored `findstr 1876` can false-match a local or remote port containing those digits; prefer the PowerShell owner filter when available.

---

## Resolving PID → binary → service

Tie the PID to the process image and any registered service name and run-as account:

```powershell
$ownerPid = 1876 # Replace with the PID observed on this host.
Get-Process -Id $ownerPid | Select-Object Id,Name,Path
Get-CimInstance Win32_Service | Where-Object ProcessId -eq $ownerPid |
  Select-Object Name,DisplayName,State,StartName,PathName
```

One PID can host multiple Windows services, and a standalone application process may have no matching `Win32_Service` row. Corroborate the process path, service name, and run-as account rather than assuming a one-to-one mapping.

> [!warning] In PowerShell, `sc` is **not** the Service Controller
> Bare `sc` is a PowerShell alias for `Set-Content`. Use `sc.exe` for service queries, or the `Get-CimInstance` cmdlets above. See [[OSCP/05-Windows-Escalation/Service-Control-with-sc#Querying services|Service-Control-with-sc]].

---

## Interpret bindings and verify reachability

The local address describes how the socket is bound on the host. It does not by itself show whether a remote client can reach the service.

| Local address | Interpretation | Remote implication |
|---|---|---|
| `127.0.0.1`, `::1` | IPv4 or IPv6 loopback | Not directly reachable from another host; local processes can connect |
| `0.0.0.0` | Wildcard IPv4 bind | Bound to local IPv4 interfaces, subject to firewall and routing |
| `::` | Wildcard IPv6 bind | Bound to local IPv6 interfaces; IPv4 behavior depends on dual-stack socket settings |
| A specific interface IP | Bound to that interface | Test from a host that can route to that interface |

> [!warning] A listener is not proof of remote reachability
> Check host firewall rules, network ACLs, and routes. Test TCP from an authorized second host with `Test-NetConnection`; use a protocol-aware check for UDP.

```powershell
Test-NetConnection -ComputerName <target> -Port <port>
```

### Example snapshot: SmarterMail

> [!example] One host and process
> The following values were observed for PID `1876` (`MailService`) on one host. They are not product defaults; verify the version and current bindings on every engagement.

| Port | Protocol / service | Bound address | Interpretation |
|---:|---|---|---|
| `25` | TCP / SMTP | `127.0.0.1`, `::1` | Loopback only |
| `110` | TCP / POP3 | `127.0.0.1`, `::1` | Loopback only |
| `143` | TCP / IMAP | `127.0.0.1`, `::1` | Loopback only |
| `587` | TCP / SMTP submission | `127.0.0.1`, `::1` | Loopback only |
| `5222` | TCP / XMPP chat | `127.0.0.1`, `::1` | Loopback only |
| `17017` | TCP / SmarterMail internal API | `0.0.0.0`, `::` | Wildcard binds; verify firewall and dual-stack behavior |

In this snapshot, ports `25`, `110`, `143`, `587`, and `5222` were loopback-bound. Port `17017` was wildcard-bound and is the first candidate to test remotely, but the bind alone does not prove it is reachable.

The same host showed ports `80` and `443` under PID `4` (`System`/HTTP.sys), and `C:\inetpub` existed. This made a separate IIS front end plausible, but did not prove that the site belonged to SmarterMail; inspect its bindings and request queues before attributing it.

## Check HTTP.sys, IIS, and application configuration

PID `4` (`System`/HTTP.sys) can own an HTTP endpoint without identifying the site or application behind it. A `C:\inetpub` directory is a clue, not proof, that IIS hosts a product's management UI. When the IIS WebAdministration module is available, enumerate the sites and bindings:

```powershell
Import-Module WebAdministration
Get-Website | Select-Object Name,State,PhysicalPath
Get-WebBinding | Select-Object Protocol,BindingInformation
```

For HTTP.sys request queues and active registrations, inspect the service state:

```cmd
netsh http show servicestate
```

`netsh http show urlacl` lists URL reservations; a reservation alone does not prove that an application is actively listening. Microsoft Learn: [Get-Website](https://learn.microsoft.com/en-us/powershell/module/webadministration/get-website), [Get-WebBinding](https://learn.microsoft.com/en-us/powershell/module/webadministration/get-webbinding), and [netsh http](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-http).

Application settings are product- and version-specific. In the observed SmarterMail installation, search its Settings directory to compare intended ports with the live listener list:

```powershell
$settings = @(
  'C:\SmarterMail\Service\Settings\*.json'
  'C:\SmarterMail\Service\Settings\*.xml'
)
Select-String -Path $settings -Pattern 'port' -ErrorAction SilentlyContinue
```

Treat the listener cmdlets as current runtime state and the settings files as configured intent. Record both if they differ.

For the engagement record, capture the PID, executable path, service name and run-as identity, protocol/port/local address, relevant configuration path, remote test vantage, and test result.

---

## Quick reference

```powershell
# live truth for one PID
$ownerPid = 1876 # Replace with the PID observed on this host.
Get-NetTCPConnection -OwningProcess $ownerPid -State Listen |
  Select-Object LocalAddress,LocalPort | Sort-Object LocalPort
Get-NetUDPEndpoint -OwningProcess $ownerPid -ErrorAction SilentlyContinue |
  Select-Object LocalAddress,LocalPort | Sort-Object LocalPort

# PID -> binary -> service
Get-Process -Id $ownerPid | Select-Object Id,Name,Path
Get-CimInstance Win32_Service | Where-Object ProcessId -eq $ownerPid |
  Select-Object Name,DisplayName,State,StartName,PathName

# the web side (IIS)
Import-Module WebAdministration
Get-Website | Select-Object Name,State,PhysicalPath
Get-WebBinding | Select-Object Protocol,BindingInformation
netsh http show servicestate

# classic fallback
netstat -ano | findstr /R /C:" 1876 *$"                  # replace 1876; matches the final PID field
```

---

## Related

- [[OSCP/05-Windows-Escalation/Service-Control-with-sc|Controlling services with sc]] — query, start, stop, and reconfigure the service once you know its name (and the `sc` = `Set-Content` PowerShell trap).
- [[OSCP/05-Windows-Escalation/05-Windows-Privilege-Escalation#Services and installer policy|Services and installer policy]] — turning a writable/misconfigured service into SYSTEM.
- [[OSCP/05-Windows-Escalation/README#Network state|First-pass network state]] — the `netstat -ano` enumeration this note builds on.
- [[OSCP/07-Pivoting/README|Pivoting and port forwarding]] — validate whether a loopback-only service can be reached through an authorized tunnel.
- Phase guide: [[OSCP/05-Windows-Escalation/README|Windows privilege escalation]].
