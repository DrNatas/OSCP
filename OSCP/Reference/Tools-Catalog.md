---
title: OSCP tool catalog
description: Commands preserved from the original reference. Replace angle-bracket
  placeholders before running; check your installed tool’s help for version-specific
  options.
tags:
  - oscp
  - tools
  - catalog
  - reference
  - htb
type: tool-catalog
---

# OSCP tool catalog

[[README#Practice exam workflow|Practice methodology]] · [[OSCP/Reference/00-Reference-Index|Reference index]]

Commands preserved from the original reference. Replace angle-bracket placeholders before running; check your installed tool’s help for version-specific options.

## Tools in the HTB notes

Pick the tool by technique, grab syntax from the [[OSCP/Reference/00-Reference-Index|reference index]], then open a worked note to see why the tool was used and what the result changed.

| Tool or tool family   | Worked HTB notes                                                  |
|-----------------------|-------------------------------------------------------------------|
| Nmap                  | [[MonitorsFour-Writeup]], [[Logging-Writeup]]                     |
| ffuf / feroxbuster    | [[Facts-Writeup]], [[MonitorsFour-Writeup]], [[NanoCorp-Writeup]] |
| BloodHound / bloodyAD | [[Logging-Writeup]], [[NanoCorp-Writeup]], [[Checkpoint-Writeup]] |
| NetExec / Impacket    | [[Pirate-Writeup]], [[Logging-Writeup]], [[Checkpoint-Writeup]]   |
| Certipy-AD            | [[Logging-Writeup]], [[Checkpoint-Writeup]]                       |
| Responder             | [[NanoCorp-Writeup]]                                              |
| Ligolo-ng             | [[Pirate-Writeup]]                                                |
| Evil-WinRM            | [[Pirate-Writeup]], [[NanoCorp-Writeup]], [[Logging-Writeup]]     |
| Volatility            | [[Checkpoint-Writeup]]                                            |

## Worked HTB examples

| Tool                  | Example note                                                    | Technique context                      |
|-----------------------|-----------------------------------------------------------------|----------------------------------------|
| BloodHound / bloodyAD | [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]     | `AddSelf` plus `ForceChangePassword`   |
| Certipy-AD            | [[Writeups/HTB-Machines/Logging-Writeup|Logging]]       | Shadow Credentials and ADCS enrollment |
| Ligolo-ng             | [[Writeups/HTB-Machines/Pirate-Writeup|Pirate]]         | Routed pivot to an internal subnet     |
| Responder             | [[Writeups/HTB-Machines/NanoCorp-Writeup|NanoCorp]]     | `.library-ms` NetNTLMv2 capture        |
| Volatility            | [[Writeups/HTB-Machines/Checkpoint-Writeup|Checkpoint]] | Memory-image hash extraction           |

## Basics & pivoting

| Name                                      | URL                                                                                                      |
|-------------------------------------------|----------------------------------------------------------------------------------------------------------|
| Chisel                                    | https://github.com/jpillora/chisel                                                                       |
| CyberChef                                 | https://gchq.github.io/CyberChef                                                                         |
| FreeRDP / xfreerdp                        | https://github.com/FreeRDP/FreeRDP                                                                       |
| Kerberos / MIT Kerberos                   | https://web.mit.edu/kerberos/                                                                            |
| libfaketime                               | https://github.com/wolfcw/libfaketime                                                                    |
| Ligolo-ng                                 | https://github.com/nicocha30/ligolo-ng                                                                   |
| Netsh PortProxy                           | https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-interface-portproxy |
| NTP / ntpdate                             | https://www.ntp.org/                                                                                     |
| OpenSSH                                   | https://www.openssh.com/                                                                                 |
| pip / pipx                                | https://pipx.pypa.io/                                                                                    |
| Plink / PuTTY                             | https://www.chiark.greenend.org.uk/~sgtatham/putty/                                                      |
| Proxychains-ng                            | https://github.com/rofl0r/proxychains-ng                                                                 |
| Samba / smbclient / rpcclient / nmblookup | https://www.samba.org/                                                                                   |
| Socat                                     | http://www.dest-unreach.org/socat/                                                                       |
| sshuttle                                  | https://github.com/sshuttle/sshuttle                                                                     |
| tmux                                      | https://github.com/tmux/tmux                                                                             |

## File transfer

| Name                         | URL                                                                                                |
|------------------------------|----------------------------------------------------------------------------------------------------|
| Certutil                     | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil          |
| curl                         | https://curl.se/                                                                                   |
| FTP                          | https://www.gnu.org/software/inetutils/                                                            |
| Impacket SMB Server          | https://github.com/fortra/impacket                                                                 |
| Info-ZIP / zip / unzip       | https://infozip.sourceforge.net/                                                                   |
| Netcat / Ncat                | https://nmap.org/ncat/                                                                             |
| PHP Built-in Web Server      | https://www.php.net/manual/en/features.commandline.webserver.php                                   |
| PowerShell Invoke-WebRequest | https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-webrequest |
| Python http.server           | https://docs.python.org/3/library/http.server.html                                                 |
| Wget                         | https://www.gnu.org/software/wget/                                                                 |

| Name                  | URL                                                          |
|-----------------------|--------------------------------------------------------------|
| BIND / dig / nslookup | https://www.isc.org/bind/                                    |
| dnsx                  | https://github.com/projectdiscovery/dnsx                     |
| enum4linux-ng         | https://github.com/cddmp/enum4linux-ng                       |
| ldapsearch / OpenLDAP | https://www.openldap.org/                                    |
| memcached             | https://memcached.org/                                       |
| Naabu                 | https://github.com/projectdiscovery/naabu                    |
| NBTscan               | https://github.com/resurrecting-open-source-projects/nbtscan |
| Net-SNMP / snmpwalk   | https://www.net-snmp.org/                                    |
| Nmap                  | https://github.com/nmap/nmap                                 |
| nikto                 | https://github.com/sullo/nikto                               |
| smbmap                | https://github.com/ShawnDEvans/smbmap                        |
| Sparta                | https://github.com/SECFORCE/sparta                           |
| Subfinder             | https://github.com/projectdiscovery/subfinder                |

| Name                       | URL                                                     |
|----------------------------|---------------------------------------------------------|
| Burp Suite                 | https://portswigger.net/burp                            |
| ffuf                       | https://github.com/ffuf/ffuf                            |
| feroxbuster                | https://github.com/epi052/feroxbuster                   |
| GitTools                   | https://github.com/internetwache/GitTools               |
| Gobuster                   | https://github.com/OJ/gobuster                          |
| fpmvuln                    | https://github.com/hannob/fpmvuln                       |
| httpx-toolkit              | https://github.com/projectdiscovery/httpx               |
| JSON Web Tokens            | https://jwt.io                                          |
| JWT_Tool                   | https://github.com/ticarpi/jwt_tool                     |
| Leaky Paths                | https://github.com/ayoubfathi/leaky-paths               |
| Nuclei                     | https://github.com/projectdiscovery/nuclei              |
| PayloadsAllTheThings       | https://github.com/swisskyrepo/PayloadsAllTheThings     |
| PHP Filter Chain Generator | https://github.com/synacktiv/php_filter_chain_generator |
| PHPGGC                     | https://github.com/ambionics/phpggc                     |
| Spose                      | https://github.com/aancw/spose                          |
| Wfuzz                      | https://github.com/xmendez/wfuzz                        |
| WhatWeb                    | https://github.com/urbanadventurer/WhatWeb              |
| WPScan                     | https://github.com/wpscanteam/wpscan                    |

## Database assessment

| Name                        | URL                                                               |
|-----------------------------|-------------------------------------------------------------------|
| Impacket mssqlclient        | https://github.com/fortra/impacket                                |
| MongoDB Shell               | https://www.mongodb.com/docs/mongodb-shell/                       |
| MySQL Client                | https://dev.mysql.com/doc/refman/en/mysql.html                    |
| PostgreSQL psql             | https://www.postgresql.org/docs/current/app-psql.html             |
| Redis CLI                   | https://redis.io/docs/latest/develop/tools/cli/                   |
| RedisModules-ExecuteCommand | https://github.com/n0b0dyCN/RedisModules-ExecuteCommand           |
| Redis RCE                   | https://github.com/Ridter/redis-rce                               |
| Redis Rogue Server          | https://github.com/n0b0dyCN/redis-rogue-server                    |
| SQLite CLI                  | https://www.sqlite.org/cli.html                                   |
| sqlcmd                      | https://learn.microsoft.com/en-us/sql/tools/sqlcmd/sqlcmd-utility |
| SQL Injection Cheatsheet    | https://tib3rius.com/sqli.html                                    |

| Name                            | URL                                                 |
|---------------------------------|-----------------------------------------------------|
| CeWL                            | https://github.com/digininja/CeWL                   |
| crunch                          | https://sourceforge.net/projects/crunch-wordlist/   |
| CUPP                            | https://github.com/Mebus/cupp                       |
| Default Credentials Cheat Sheet | https://github.com/ihebski/DefaultCreds-cheat-sheet |
| DonPAPI                         | https://github.com/login-securite/DonPAPI           |
| fcrackzip                       | https://www.kali.org/tools/fcrackzip/               |
| Firefox Decrypt                 | https://github.com/unode/firefox_decrypt            |
| GPP Decrypt                     | https://github.com/t0thkr1s/gpp-decrypt             |
| hashcat                         | https://hashcat.net/hashcat                         |
| Hydra                           | https://github.com/vanhauser-thc/thc-hydra          |
| John                            | https://github.com/openwall/john                    |
| keepass-dump-masterkey          | https://github.com/CMEPW/keepass-dump-masterkey     |
| KeePwn                          | https://github.com/Orange-Cyberdefense/KeePwn       |
| Kerbrute                        | https://github.com/ropnop/kerbrute                  |
| LaZagne                         | https://github.com/AlessandroZ/LaZagne              |
| mimikatz                        | https://github.com/gentilkiwi/mimikatz              |
| NetExec                         | https://github.com/Pennyw0rth/NetExec               |
| ntlm.pw                         | https://ntlm.pw                                     |
| OpenSSL                         | https://www.openssl.org/                            |
| pypykatz                        | https://github.com/skelsec/pypykatz                 |
| Username Anarchy                | https://github.com/urbanadventurer/username-anarchy |

## Exploitation & post exploitation

| Name                       | URL                                                                            |
|----------------------------|--------------------------------------------------------------------------------|
| Evil-WinRM                 | https://github.com/Hackplayers/evil-winrm                                      |
| Metasploit                 | https://github.com/rapid7/metasploit-framework                                 |
| Mono / monodis             | https://www.mono-project.com/docs/tools+libraries/tools/monodis/               |
| dnSpyEx                    | https://github.com/dnSpyEx/dnSpy                                               |
| ILSpy / ilspycmd           | https://github.com/icsharpcode/ILSpy                                           |
| JetBrains dotPeek          | https://www.jetbrains.com/decompiler/                                          |
| ADCSKiller                 | https://github.com/grimlockx/ADCSKiller                                        |
| ADCSTemplate               | https://github.com/GoateePFE/ADCSTemplate                                      |
| ADMiner                    | https://github.com/Mazars-Tech/AD_Miner                                        |
| adPEAS                     | https://github.com/ajm4n/adPEAS                                                |
| BloodHound                 | https://github.com/BloodHoundAD/BloodHound                                     |
| BloodHound Python          | https://github.com/dirkjanm/BloodHound.py                                      |
| bloodyAD                   | https://github.com/CravateRouge/bloodyAD                                       |
| Certify                    | https://github.com/GhostPack/Certify                                           |
| Certipy / certipy-ad       | https://github.com/ly4k/Certipy                                                |
| Copy-FileSeBackupPrivilege | https://github.com/giuliano108/SeBackupPrivilege                               |
| GTFOBins                   | https://gtfobins.github.io                                                     |
| GodPotato                  | https://github.com/BeichenDream/GodPotato                                      |
| Impacket                   | https://github.com/fortra/impacket                                             |
| JAWS                       | https://github.com/411Hall/JAWS                                                |
| JuicyPotatoNG              | https://github.com/antonioCoco/JuicyPotatoNG                                   |
| krbrelayx / dnstool.py     | https://github.com/dirkjanm/krbrelayx                                          |
| LAPSDumper                 | https://github.com/n00py/LAPSDumper                                            |
| LES                        | https://github.com/The-Z-Labs/linux-exploit-suggester                          |
| LinPEAS                    | https://github.com/carlospolop/linpeas                                         |
| LinEnum                    | https://github.com/rebootuser/LinEnum                                          |
| logrotten                  | https://github.com/whotwagner/logrotten                                        |
| lsassy                     | https://github.com/Hackndo/lsassy                                              |
| nanodump                   | https://github.com/fortra/nanodump                                             |
| Neo4j                      | https://neo4j.com/                                                             |
| PassTheCert                | https://github.com/AlmondOffSec/PassTheCert                                    |
| PetitPotam                 | https://github.com/topotam/PetitPotam                                          |
| PKINITtools                | https://github.com/dirkjanm/PKINITtools                                        |
| powercat                   | https://github.com/besimorhino/powercat                                        |
| PowerView                  | https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1 |
| PrintSpoofer               | https://github.com/itm4n/PrintSpoofer                                          |
| PrivescCheck               | https://github.com/itm4n/PrivescCheck                                          |
| pspy                       | https://github.com/DominicBreuker/pspy                                         |
| pwncat                     | https://github.com/calebstewart/pwncat                                         |
| RogueWinRM                 | https://github.com/antonioCoco/RogueWinRM                                      |
| Rubeus                     | https://github.com/GhostPack/Rubeus                                            |
| RunasCs                    | https://github.com/antonioCoco/RunasCs                                         |
| Seatbelt                   | https://github.com/GhostPack/Seatbelt                                          |
| SharpEfsPotato             | https://github.com/bugch3ck/SharpEfsPotato                                     |
| SharpHound                 | https://github.com/BloodHoundAD/SharpHound                                     |
| Sysinternals PsExec        | https://learn.microsoft.com/en-us/sysinternals/downloads/psexec                |
| WADComs                    | https://wadcoms.github.io                                                      |
| WESNG                      | https://github.com/bitsadmin/wesng                                             |
| Whisker                    | https://github.com/eladshamir/Whisker                                          |
| pyWhisker                  | https://github.com/ShutdownRepo/pywhisker                                      |
| wsuks                      | https://github.com/NeffIsBack/wsuks                                            |
| ZeroLogon Tester           | https://github.com/SecuraBV/CVE-2020-1472                                      |

## Payloads & shells

| Name       | URL                                                                               |
|------------|-----------------------------------------------------------------------------------|
| ExifTool   | https://exiftool.org/                                                             |
| Groovy     | https://groovy-lang.org/                                                          |
| MSFVenom   | https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-msfvenom.html |
| PowerShell | https://github.com/PowerShell/PowerShell                                          |

## Virtualization & hypervisor

| Name                               | URL                                                                   |
|------------------------------------|-----------------------------------------------------------------------|
| QEMU / qemu-nbd                    | https://www.qemu.org/                                                 |
| VMware ESXi Command-Line Interface | https://developer.broadcom.com/xapis/esxcli-command-reference/latest/ |
| VMware PowerCLI                    | https://developer.broadcom.com/powercli                               |

## Social engineering & WebDAV

| Name    | URL                              |
|---------|----------------------------------|
| Swaks   | https://github.com/jetmore/swaks |
| WsgiDAV | https://github.com/mar10/wsgidav |

## Windows built-ins

| Name                                            | URL                                                                                               |
|-------------------------------------------------|---------------------------------------------------------------------------------------------------|
| Certreq                                         | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1        |
| DiskShadow                                      | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskshadow       |
| PsExec                                          | https://learn.microsoft.com/en-us/sysinternals/downloads/psexec                                   |
| Schtasks                                        | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks         |
| Volume Shadow Copy Service / VShadow            | https://learn.microsoft.com/en-us/windows/win32/vss/volume-shadow-copy-service-portal             |
| Windows Commands                                | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands |
| Windows Management Instrumentation Command-line | https://learn.microsoft.com/en-us/windows/win32/wmisdk/wmic                                       |
| Windows Remote Management                       | https://learn.microsoft.com/en-us/windows/win32/winrm/portal                                      |

## Exploit databases

| Database         | URL                             |
|------------------|---------------------------------|
| 0day.today       | https://0day.today              |
| Exploit Database | https://www.exploit-db.com      |
| Packet Storm     | https://packetstormsecurity.com |
| Sploitus         | https://sploitus.com            |

## Reporting tools

| Name                       | URL                                            |
|----------------------------|------------------------------------------------|
| OSCP-Note-Vault            | https://github.com/0xsyr0/OSCP-Note-Vault      |
| SysReptor                  | https://github.com/Syslifters/sysreptor        |
| SysReptor OffSec Reporting | https://github.com/Syslifters/OffSec-Reporting |
| SysReptor Portal           | https://oscp.sysreptor.com/oscp/signup/        |

## Social media resources

| Name             | URL                                                           |
|------------------|---------------------------------------------------------------|
| HackTricks       | https://book.hacktricks.xyz/                                  |
| IppSec (YouTube) | https://www.youtube.com/channel/UCa6eh7gCkpPo5XXUDfygQQA      |
| IppSec.rocks     | https://ippsec.rocks/?#                                       |
| 0xdf             | https://0xdf.gitlab.io/                                       |
| Rana Khalil      | https://rana-khalil.gitbook.io/hack-the-box-oscp-preparation/ |
| Hacking Articles | https://www.hackingarticles.in/                               |
