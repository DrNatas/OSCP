---
title: Golden Ticket
description: A Golden Ticket is a forged Kerberos TGT signed with the domain krbtgt key, granting attacker-chosen identity and group claims across the domain.
topic: Domain Dominance
tags:
  - oscp
  - pentest
  - active-directory
  - domain-dominance
  - kerberos
  - persistence
  - golden-ticket
  - mimikatz
  - sec560
---

# Golden Ticket

> [!note] Definition
> A **Golden Ticket** is a **forged Kerberos TGT**, signed with the domain **`krbtgt` key**. Because the KDC trusts anything encrypted with that key, false identity and group claims appear authentic — giving maximum access for an attacker-chosen period.

> [!quote] Name origin
> From the Willy Wonka movie — the Golden Ticket grants full access to the chocolate factory. First described by Skip Duckwall and Benjamin Delpy in *"Abusing Microsoft Kerberos — Sorry you guys don't get it"* at [Black Hat USA 2014](https://blackhat.com/us-14/archives.html).

## Domain dominance and AD persistence

**Domain dominance** means enough control over AD to change who can sign in or what they can access across the domain. **Persistence** means retaining a way back after the original session ends or an admin resets a compromised password.

The domain's **`krbtgt`** account protects every user's TGT across the domain. Resetting one user's password leaves that **shared trust in place** — so a Golden Ticket survives ordinary password resets. A forged identity can carry broad privileges, but each resource still applies its own access rules.

---

## The forged TGT

The TGT is **encrypted using the KDC long-term (LT) key**, which is the **`krbtgt` NT hash**.

Example TGT contents (SEC560 lab):

```text
Start / End / MaxRenew: 05/12/2022 07:12:18 ; 05/12/2022 17:12:18 ; 12/12/2022 07:12:18
Service Name: krbtgt; sec560.private
Target Name:  krbtgt; sec560.private.com
Client Name:  erik; sec560.private
Flags: 40e10000
Session Key: 0x00000012eb212eb23ca12eb23c45eb4124af9010bf13f...<snip>
```

It carries a **Privilege Attribute Certificate (PAC)** with the authorization data:

```text
Username: tim
SID: S-1-5-21-409 … <snip>
Groups: Domain Admins … <snip>
```

### Reading the fields

| Field | Example value | What it means |
|---|---|---|
| Client | `erik; sec560.private` | The identity the ticket represents. |
| Service | `krbtgt; sec560.private` | Ticket is for the domain's ticket-granting service (it's a TGT). |
| Start / End | 05 Dec 2022 07:12 → 17:12 | Validity window (here, 10 hours). |
| MaxRenew | 12 Dec 2022 07:12 | Renew-until deadline; the ticket still expires at End. |
| PAC | SID + group memberships | The claimed privileges — forged to include e.g. Domain Admins. |

> [!important] Both signatures use the krbtgt hash
> The PAC is "Signed using Target LT Key" **and** "Signed using KDC LT Key" — for a TGT, the **target and KDC keys are identical** (both the `krbtgt` hash). An integrity check passing therefore proves nothing once that key is exposed.

## What you need to forge one

A valid TGT + PAC needs the Target LT Key and the KDC LT Key — the **same thing for a TGT: the `krbtgt` key**. So obtain the **NT hash (RC4)** or the **AES key** of the `krbtgt` account:
- Extracted from **memory**, or from the **AD database and its backups** — see [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit backups]] and [[OSCP/06-Active-Directory/12-DCSync|DCSync]].
- Everything else is **not secret**: the **domain name** and the **domain SID** (`S-1-5-21-XXXX-YYYY-ZZZZ`).

---

## Kerberos flow with a Golden Ticket

> [!note] AS-REQ / AS-REP are SKIPPED
> With a Golden Ticket the **first interaction is a TGS-REQ** (service-ticket request) using the forged TGT. The KDC never issued the TGT, so there is **no prior AS-REQ / AS-REP** for it.

| Exchange | Normal sign-in | With a Golden Ticket |
|---|---|---|
| AS-REQ / AS-REP | Client authenticates to the KDC and gets a TGT. | **Skipped** — the forged TGT already exists. |
| TGS-REQ / TGS-REP | Client presents the TGT, requests a service ticket. | KDC accepts the forged TGT and issues a **genuine** service ticket on false claims. |
| AP-REQ | Client presents the service ticket to the server. | Server sees a KDC-issued ticket; its logon records alone look ordinary. |

> [!tip] Why the missing AS-REQ/AS-REP isn't an easy detection
> Kerberos is **stateless** — the DC doesn't track prior AS-REQ/AS-REP before a TGS-REQ. Alerting on a lone TGS-REQ floods with false positives (e.g., a TGT from DC01 used against DC02).

## Properties

- **Created without any interaction with the DC** ("homemade") — possible because Kerberos is stateless and the DC doesn't track previously issued TGTs.
- Typically forged for an **administrative account** — e.g., **RID 500** or a member of **Domain Admins**.
- Lifetime is **attacker-chosen** (see the lifetime note below).

> [!important] Lifetime & renewal — don't confuse the two defaults
> - **Kerberos default** TGT lifetime is **10 hours**, renewable for **7 days** (per domain policy).
> - A Golden Ticket is **forged**, so the attacker **sets** the lifetime. Mimikatz historically defaulted to **10 years** when forging — that's where "10 years by default" comes from, but it's the **tool's forging default, not a Kerberos default** and not a defining feature.
> - A ticket whose lifetime **exceeds domain policy** is itself an **IOC** — careful operators set a realistic lifetime to blend in.

> [!warning] Why access persists
> A single TGT expires, but **exposure of the `krbtgt` key outlasts any one ticket**. Waiting for a ticket to expire does not resolve the compromise — only a key reset does (see Recovery).

---

## Tools & generation

- **`ticketer.py`** (Impacket) — forge on Linux.
- **Mimikatz** — the original forger (`kerberos::golden`).
- **Most C2 frameworks** — load the ticket straight into memory.

**You need:** the **`krbtgt` NT hash**, the **domain SID**, and the **full domain name**.

### Mimikatz

```text
mimikatz # kerberos::golden /user:Administrator /domain:sec560.local /sid:S-1-5-21-721047592-4068106649-2889670365 /krbtgt:5525e655c...e2cc5621fb3 /ptt
```

- `/ptt` injects directly into memory; use `/ticket:golden.kirbi` instead to save to a file.

### ticketer.py (Impacket)

```bash
ticketer.py -domain-sid S-1-5-21-721047592-4068106649-2889670365 -domain sec560.local -nthash 5525e655c...e2cc5621fb3 Administrator
```

Then use the cache (same as a silver ticket):

```bash
export KRB5CCNAME=Administrator.ccache
psexec.py sec560.local/Administrator@dc01 -k -no-pass
```

---

## Golden vs. Silver ticket

| Question | Golden Ticket | [[OSCP/06-Active-Directory/09-Silver-Ticket|Silver Ticket]] |
|---|---|---|
| Which ticket is forged? | A **TGT** | A **service ticket** |
| Whose key is compromised? | The domain's **`krbtgt`** account | The **service/computer** account for that service |
| Who receives the forged ticket? | The **KDC**, on a service-ticket request | The **destination service**, on connect |
| Scope | **Many services** across the domain | **Only** services that accept that key |
| Investigate | TGT issuance (**4768**) + service requests (**4769**) | Service requests (**4769**) + destination-server activity |

**Pass-the-ticket (PTT)** = using an existing ticket to authenticate. Golden/Silver say which ticket was *forged*; a stolen legitimate ticket can also be reused, so PTT evidence alone doesn't prove forgery.

## How the other techniques compare

| Technique | What it affects | What defenders review |
|---|---|---|
| [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit exposure]] | A DB copy exposes hashes and secrets. | Unexpected DB copies/backups, DC access. |
| Rogue Domain Admin account | Privileged access via group membership. | Domain Admins changes, nested groups. |
| [[OSCP/06-Active-Directory/11-Skeleton-Key|Skeleton Key]] | Patched auth accepts an alternate password. | DC integrity, odd auth behavior. |
| [[OSCP/06-Active-Directory/12-DCSync|DCSync]] | Abused replication rights expose secrets. | Replication from unexpected hosts/accounts. |
| [[OSCP/06-Active-Directory/13-DCShadow|DCShadow]] | Rogue replication source writes changes. | Unexpected DC registrations, object changes. |
| Golden Ticket | Forged TGT undermines identity/group claims. | Ticket issuance + corresponding logons. |

**Study distinction.** DCSync **reads** directory data; DCShadow **writes** via replication. Copying `NTDS.dit` or abusing DCSync exposes credentials, but neither *by itself* creates a permanent sign-in method — the Golden Ticket is what turns a stolen `krbtgt` key into durable access.

---

## Detection

Read-only check on a DC's Security log:

```powershell
$filter = @{
    LogName   = 'Security'
    Id        = 4768, 4769
    StartTime = (Get-Date).AddHours(-1)
}
Get-WinEvent -FilterHashtable $filter -Oldest |
    Format-List TimeCreated, Id, MachineName, Message
```

- **4768** — TGT request: check account, client address, result code.
- **4769** — service-ticket request: match account/address, then service name and result; verify actual access in the file-server logs.

> [!example] Why a missing 4768 is inconclusive
> DC01 issues a TGT at 09:30; at 10:15 the client uses that cached TGT to request a service ticket from DC02. Searching DC02 from 10:00–11:00 shows a 4769 with no matching 4768 — the time window and controller choice explain the gap. Check earlier records, other controllers, and audit coverage. A ticket used **beyond the domain's allowed lifetime** is a stronger signal.

## Recovery

Contain first — remove unauthorized DC access and replication rights, or replacement keys get exposed again. Writable DCs keep the **current and previous `krbtgt` keys**, so Microsoft's guidance calls for **two coordinated resets**. Verify replication and allow for the domain's ticket lifetimes **between** the resets.

## See also

- [[OSCP/06-Active-Directory/12-DCSync|DCSync]]
- [[OSCP/06-Active-Directory/13-DCShadow|DCShadow]]
- [[OSCP/06-Active-Directory/10-NTDS-dit-Backups|NTDS.dit backups]]
- [[OSCP/06-Active-Directory/11-Skeleton-Key|Skeleton Key]]
- [[OSCP/06-Active-Directory/09-Silver-Ticket|Silver Ticket]]
- [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes#Kerberos protocol|Kerberos study notes]]
