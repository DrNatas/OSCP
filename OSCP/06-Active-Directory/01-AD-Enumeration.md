---
title: Active Directory enumeration
description: LDAP queries, Kerberos enumeration, trust mapping, ACL auditing
tags:
  - enumeration
  - active-directory
  - oscp
  - ad
difficulty: Intermediate
tools:
  - NetExec
  - ldapsearch
  - PowerView
  - BloodHound
  - Kerbrute
---

# Active Directory enumeration

[NetExec documentation](https://www.netexec.wiki/) · [SMB enumeration](https://www.netexec.wiki/smb-protocol/enumeration) · [LDAP users](https://www.netexec.wiki/ldap-protocol/enumerate-users) · [LDAP groups](https://www.netexec.wiki/ldap-protocol/enumerate-group-members) · [LDAP queries](https://www.netexec.wiki/ldap-protocol/query-ldap) · [AS-REP roasting](https://www.netexec.wiki/ldap-protocol/asreproast) · [Kerberoasting](https://www.netexec.wiki/ldap-protocol/kerberoasting) · [DACL reading](https://www.netexec.wiki/ldap-protocol/read-dacl-right) · [LAPS](https://www.netexec.wiki/smb-protocol/defeating-laps)

> Run examples only against an authorized lab or assessment scope. NetExec examples use the Bash variables set below. Keep real passwords out of shell history. NetExec syntax changes between releases; check `nxc ldap --help` and `nxc smb --help` on the installed version. The current LDAP option is `--find-delegation`; older `--trusted-for-delegation` examples are marked removed.
>
> Kerberos-specific theory and checks also appear in [[OSCP/06-Active-Directory/07-Kerberos-Study-Notes|Kerberos notes]].

## NetExec setup

Set these values for the lab. The password is entered silently so it is not saved in the shell command history.

```bash
DC_FQDN='dc01.example.local'
DC_IP='192.0.2.10'
AD_DOMAIN='example.local'
AD_BASE_DN='DC=example,DC=local'
IT_OU_DN='OU=IT,DC=example,DC=local'
CONFIG_DN="CN=Configuration,$AD_BASE_DN"
AD_USER='labuser'
AD_USERS='users.txt'
AD_PASSWORDS='passwords.txt'
TARGET='192.0.2.20'
TARGETS='targets.txt'
SHARE='SYSVOL'

read -r -s -p 'Lab password: ' AD_PASSWORD
printf '\n'
```

The domain controller and target values are examples; replace them with the scoped lab values. `TARGETS` should be a newline-delimited host list. `AD_USERS` and `AD_PASSWORDS` should point to newline-delimited username and password files.

For examples that validate one password against a user list, replace `ONE_LAB_CANDIDATE` with a single lab candidate and check the domain lockout policy first.

## NetExec inventory

```bash
nxc --version
nxc ldap --help
nxc smb --help
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --get-sid
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --dc-list --dns-server "$DC_IP"
nxc smb "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --shares
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --users
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --computers
```

Treat results as inventory. Share listings do not prove file access, and successful authentication does not establish administrative rights on another service.

## 1. LDAP enumeration

### Targeted LDAP queries

#### Discovery phase

NetExec can report the domain SID, domain controllers, and domain-object attributes. Use ldapsearch for Root DSE naming contexts and server capabilities.

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --get-sid
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --dc-list --dns-server "$DC_IP"
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(objectClass=domain)' 'distinguishedName objectSid'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -s base namingContexts
ldapsearch -H "ldap://$DC_FQDN" -x -s base -b '' '(objectClass=*)' '*' '+'
```

#### User enumeration

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --users
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --ous IT
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$IT_OU_DN" --query '(&(objectCategory=person)(objectClass=user))' 'sAMAccountName userPrincipalName displayName mail'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(&(objectCategory=person)(objectClass=user))' sAMAccountName userPrincipalName displayName mail
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$IT_OU_DN" '(&(objectCategory=person)(objectClass=user))' sAMAccountName
```

#### Group enumeration

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups 'Domain Admins'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query "(memberOf=CN=Domain Admins,CN=Users,$AD_BASE_DN)" 'sAMAccountName memberOf'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(objectClass=group)' cn member
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(cn=Domain Admins)' member
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" "(memberOf=CN=Domain Admins,CN=Users,$AD_BASE_DN)" sAMAccountName memberOf
```

The LDAP filter returns direct membership. Use BloodHound's group collection below to follow nested membership paths.

#### Computer enumeration

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --computers
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --dc-list --dns-server "$DC_IP"
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(objectCategory=computer)' 'dNSHostName operatingSystem description primaryGroupID'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(objectCategory=computer)' dNSHostName operatingSystem description
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(primaryGroupID=516)' dNSHostName
```

#### LAPS password discovery

The LDAP query returns only attributes that the supplied identity can read. It covers legacy LAPS and the Windows LAPS clear-text attribute; encrypted Windows LAPS values need their authorized decryption path.

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(|(ms-MCS-AdmPwd=*)(msLAPS-Password=*))' 'sAMAccountName ms-MCS-AdmPwd msLAPS-Password'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(|(ms-MCS-AdmPwd=*)(msLAPS-Password=*))' sAMAccountName ms-MCS-AdmPwd msLAPS-Password
```

For LAPS-aware SMB authentication, NetExec's `--laps` option uses the LAPS account for the target. It does not replace the LDAP query above.

```bash
nxc smb "$TARGET" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --laps
```

#### Anonymous LDAP binding

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u '' -p '' --no-smb --users
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -b "$AD_BASE_DN" '(objectClass=user)' sAMAccountName
```

An accepted anonymous bind does not guarantee the directory allows user searches.

---

## 2. Kerberos enumeration

### Kerberos user checks and password validation

NetExec can test a supplied username list for AS-REP roastable accounts and can validate an approved password candidate. Kerbrute remains useful for Kerberos-specific username checks.

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USERS" -p '' --asreproast asreproast.txt
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USERS" -p 'ONE_LAB_CANDIDATE' --continue-on-success
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORDS" --continue-on-success
```

Use only a single approved candidate for a spray and follow the lab's account lockout policy. NetExec's AS-REP check tests the supplied names for that Kerberos condition; it is not identical to Kerbrute's general user enumeration.

```bash
./kerbrute userenum -d "$AD_DOMAIN" --dc "$DC_FQDN" "$AD_USERS" -t 10
./kerbrute passwordspray -d "$AD_DOMAIN" --dc "$DC_FQDN" "$AD_USERS" 'ONE_LAB_CANDIDATE' -t 1
./kerbrute bruteuser -d "$AD_DOMAIN" --dc "$DC_FQDN" "$AD_PASSWORDS" "$AD_USER"
```

### GetNPUsers: AS-REP roasting

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USERS" -p '' --asreproast asreproast.txt
```

The Impacket fallback requests hashes for the supplied users:

```bash
impacket-GetNPUsers "$AD_DOMAIN"/ -usersfile "$AD_USERS" -dc-ip "$DC_IP" -request
hashcat -m 18200 asreproast.txt wordlist.txt
```

---

## 3. Domain trust enumeration

### Trust discovery via LDAP

NetExec's raw LDAP query can list trust objects and their direction/type attributes. `--dc-list` lists domain controllers.

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(objectClass=trustedDomain)' 'cn trustDirection trustType trustAttributes'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --dc-list --dns-server "$DC_IP"
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(objectClass=trustedDomain)' cn trustDirection trustType trustAttributes
```

Trust direction values are 0 (disabled), 1 (inbound), 2 (outbound), and 3 (bidirectional).

### Via PowerView

```powershell
Get-DomainTrust
Get-DomainTrust -Domain <DOMAIN1> | Select-Object -Property "SourceName","TargetName","TrustDirection"
Get-ForestTrust -Forest <FOREST>
```

NetExec examples for trust objects and BloodHound trust mapping:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(objectClass=trustedDomain)' 'cn trustDirection trustType trustAttributes'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c Trusts --dns-server "$DC_IP"
```

---

## 4. Group policy and DACL enumeration

### Group policy discovery

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "CN=Policies,CN=System,$AD_BASE_DN" --query '(objectClass=groupPolicyContainer)' 'displayName gPCFileSysPath'
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "CN=Policies,CN=System,$AD_BASE_DN" '(objectClass=groupPolicyContainer)' displayName gPCFileSysPath
```

Review the referenced SYSVOL files for settings such as autologon credentials, scheduled tasks, and passwords in preference files.

### ACL enumeration with BloodHound

NetExec can collect BloodHound data directly from the assessment host:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c All --dns-server "$DC_IP"
```

BloodHound visualizes ACLs and privilege paths. SharpHound is the Windows-hosted fallback:

```powershell
. .\SharpHound.ps1
Invoke-BloodHound -CollectionMethod All,LoggedOn -NoSaveCache
```

Import the generated archive into BloodHound CE. For a focused ACL collection, use `-c ACL`; for certificate services, use `-c ADCS`.

### Manual DACL checks

NetExec's `daclread` module reads an object's access control entries. BloodHound can also collect ACL and AD CS relationships.

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" -M daclread -o TARGET=Administrator ACTION=read
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c ACL --dns-server "$DC_IP"
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c ADCS --dns-server "$DC_IP"
```

For a DCSync-rights review of the domain root:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" -M daclread -o "TARGET_DN=$AD_BASE_DN" ACTION=read RIGHTS=DCSync
```

Certify remains a Windows-side fallback for CA and template inspection or certificate requests:

```powershell
.\Certify.exe cas /ca:<CA_NAME>
.\Certify.exe req /template:SubCA /caname:<CA_NAME>
```

---

## 5. Service principal name enumeration

### Kerberoasting

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(servicePrincipalName=*)' 'servicePrincipalName sAMAccountName userAccountControl'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --kerberoasting kerberoast.txt
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(servicePrincipalName=*)' servicePrincipalName sAMAccountName userAccountControl
impacket-GetUserSPNs "$AD_DOMAIN/$AD_USER" -dc-ip "$DC_IP" -request
hashcat -m 13100 kerberoast.txt wordlist.txt
```

NetExec's Kerberoasting option requires a valid domain credential (or an eligible AS-REP-roastable account). Do not use `--targeted-kerberoast` unless the assessment explicitly permits the temporary SPN modification it performs.

---

## 6. PowerView fallback: Windows-native enumeration

PowerView remains useful when working from a Windows foothold or when a query needs its object-aware output.

```powershell
. .\PowerView.ps1

Get-DomainUser | Select-Object -Property "samaccountname","description","pwdLastSet"
Get-DomainUser -Spn | Select-Object -Property "samaccountname","serviceprincipalname"

Get-DomainGroup | Select-Object -Property "name","description"
Get-DomainGroupMember -Identity "Domain Admins" | Select-Object MemberName

Get-DomainComputer | Select-Object -Property "dnshostname","operatingsystem"
Get-DomainComputer -Spn | Select-Object -Property "dnshostname","serviceprincipalname"

Get-ForestDomain
Get-DomainTrust
Get-ForestTrust
```

Equivalent NetExec inventory:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --users
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups 'Domain Admins'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --computers
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c Trusts --dns-server "$DC_IP"
```

### PowerSploit and PowerView Get-Net aliases

[PowerSploit](https://powersploit.readthedocs.io/en/latest/Recon/) ships the same functions under the older Get-Net names used in PWK material.

```powershell
powershell -ep bypass
Import-Module .\PowerSploit.ps1

Get-NetDomain
Get-NetUser
Get-NetGroup
Get-NetComputer | Select-Object operatingsystem
```

Equivalent NetExec commands:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --get-sid
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --users
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --computers
```

### ACL and ACE enumeration

```powershell
Get-ObjectAcl -Identity <USERNAME>
Convert-SidToName S-1-5-21-1987370270-658905905-1781884369-1104
Get-ObjectAcl -Identity "<GROUP>" |
    Where-Object {$_.ActiveDirectoryRights -eq "GenericAll"} |
    Select-Object SecurityIdentifier,ActiveDirectoryRights
```

A `GenericAll` ACE returns a `SecurityIdentifier`. Resolve it to identify the principal that holds the right.

Equivalent NetExec checks:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" -M daclread -o "TARGET=$AD_USER" ACTION=read
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c ACL --dns-server "$DC_IP"
```

### Local admin access and sessions

```powershell
Find-LocalAdminAccess
Get-NetSession -ComputerName <COMPUTER-NAME>
```

NetExec tests the supplied identity against each SMB host. Successful admin checks are marked in the output. Session enumeration requires the target to permit the requested remote query.

```bash
nxc smb "$TARGETS" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD"
nxc smb "$TARGET" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --smb-sessions
nxc smb "$TARGET" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --loggedon-users
```

### Service principal name enumeration

```powershell
Get-NetUser -SPN | Select-Object samaccountname,serviceprincipalname
setspn -L <SERVICE-NAME>
```

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(servicePrincipalName=*)' 'sAMAccountName servicePrincipalName'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --kerberoasting kerberoast.txt
```

### Hunting credentials on domain shares

```powershell
Find-InterestingDomainShareFile
Find-InterestingDomainShareFile -Include *cred*,*password*,*config*,*.vmdk,*.kdbx
```

NetExec can inventory share access and search filenames plus file contents on a scoped share:

```bash
nxc smb "$TARGETS" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --shares
nxc smb "$TARGETS" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --spider "$SHARE" --content --pattern 'password' 'credential' 'secret' 'config' 'vmdk' 'kdbx'
```

The SMB spider follows the identity's share permissions. [Snaffler](https://github.com/SnaffCon/Snaffler) is another option for classifying files when you can run a binary.

---

## 7. Credential harvesting

### LAPS: Local Administrator Password Solution

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(|(ms-MCS-AdmPwd=*)(msLAPS-Password=*))' 'sAMAccountName ms-MCS-AdmPwd msLAPS-Password'
nxc smb "$TARGET" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --laps
```

```bash
ldapsearch -x -H "ldap://$DC_FQDN" -D "$AD_USER@$AD_DOMAIN" -W -b "$AD_BASE_DN" '(|(ms-MCS-AdmPwd=*)(msLAPS-Password=*))' sAMAccountName ms-MCS-AdmPwd msLAPS-Password
```

### Default credentials

Common AD accounts and locations to review include:

- `krbtgt` (normally protected and strong; do not assume it has a default password)
- Service accounts stored in Group Policy
- `IMIS\<service>` identities
- SQL service accounts
- Application pool identities

Test one authorized candidate against a scoped user list, then validate any recovered credential against the intended service:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USERS" -p 'ONE_LAB_CANDIDATE' --continue-on-success
nxc smb "$TARGETS" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --shares
```

---

## 8. Dangerous AD misconfigurations

| Misconfiguration | Check | Impact |
|---|---|---|
| AS-REP roastable | Kerberos preauthentication disabled | Offline password cracking |
| Kerberoastable | Service accounts with SPNs | Offline password cracking |
| Unconstrained or constrained delegation | Delegation flags and SPNs | Potential privilege escalation |
| Resource-based constrained delegation | `msDS-AllowedToActOnBehalfOfOtherIdentity` | Potential privilege escalation |
| LAPS readable by the current identity | LAPS password attributes and ACLs | Local admin access |
| gMSA password readable | Rights to read `msDS-ManagedPassword` | Access as that gMSA; impact depends on its memberships |
| Certificate template abuse | Enrollable templates with risky settings | Potential privilege escalation |
| Print Spooler lead | Service presence plus vulnerability prerequisites | Impact depends on the confirmed vulnerability |

NetExec checks corresponding to the table:

```bash
# AS-REP roastable accounts from the supplied user list
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USERS" -p '' --asreproast asreproast.txt

# SPN accounts and Kerberoastable service tickets
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --kerberoasting kerberoast.txt

# Unconstrained, constrained, and resource-based delegation on enabled accounts
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --find-delegation

# Legacy and Windows LAPS clear-text attributes readable by this identity
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(|(ms-MCS-AdmPwd=*)(msLAPS-Password=*))' 'sAMAccountName ms-MCS-AdmPwd msLAPS-Password'

# gMSA passwords, if this identity has read rights
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --gmsa

# AD CS certificate authorities and templates in BloodHound CE
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c ADCS --dns-server "$DC_IP"

# Certificate template attributes from the Configuration naming context
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$CONFIG_DN" --query '(objectClass=pKICertificateTemplate)' 'cn msPKI-Certificate-Name-Flag msPKI-Enrollment-Flag'

# Print Spooler service presence; this alone does not prove a vulnerability
nxc smb "$TARGET" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" -M spooler
```

NetExec's delegation query covers enabled accounts. Review the returned attributes and ACLs manually; the presence of a service or setting alone does not prove exploitability.

---

## AD enumeration checklist

- [ ] Domain name and FQDN identified
- [ ] Domain controllers located and fingerprinted
- [ ] Users enumerated, including admins and service accounts
- [ ] Groups listed and memberships mapped
- [ ] Computers enumerated
- [ ] Domain trusts mapped
- [ ] AS-REP roastable users checked
- [ ] Kerberoastable service accounts checked
- [ ] LAPS attributes checked where permitted
- [ ] Group Policy Objects and SYSVOL settings reviewed
- [ ] Certificate authorities and templates enumerated
- [ ] Delegation settings reviewed
- [ ] DACL relationships reviewed with BloodHound

Core NetExec commands for this checklist:

```bash
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --get-sid
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --dc-list --dns-server "$DC_IP"
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --users
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --groups
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --computers
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --base-dn "$AD_BASE_DN" --query '(objectClass=trustedDomain)' 'cn trustDirection trustType trustAttributes'
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --asreproast asreproast.txt
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --kerberoasting kerberoast.txt
nxc ldap "$DC_FQDN" -d "$AD_DOMAIN" -u "$AD_USER" -p "$AD_PASSWORD" --bloodhound -c All --dns-server "$DC_IP"
```

---

## Related notes

- [[OSCP/Reference/Active-Directory|AD Attacks]]
- [[OSCP/Reference/Windows#Windows Privilege Escalation|Windows PrivEsc]]
- [[OSCP/Reference/Active-Directory#AD CS (Active Directory Certificate Services)|NTLM Relay]]

---

**Reference note:** examples require target-specific prerequisites, appropriate authorization, and tool-version checks.
