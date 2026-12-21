---
title: Credential hunting on Linux
description: Find reusable passwords and keys in files, configs, histories, and
  SSH material, then pivot with them to a higher-privileged account.
tags:
  - oscp
  - techniques
  - linux
  - privilege-escalation
  - credentials
---

# Credential hunting on Linux

[[OSCP/04-Linux-Escalation/README|Phase guide]] · [[OSCP/04-Linux-Escalation/Linux-Privilege-Escalation|Privesc overview]]

Reused credentials are one of the most reliable privesc paths: a password in a config file or history is often also root's password, a database password, or another user's. Hunt broadly, then try what you find against `su`, `sudo -l`, SSH, and any local service.

## Search files and configs

```bash
grep -riI 'password' / 2>/dev/null                              # passwords anywhere readable (noisy; narrow with a path)
find ./ -type f -exec grep --color=always -i -I 'password' {} \;  # passwords under the current tree
grep -riIE 'pass|pwd|secret|api[_-]?key|token' /var/www /opt /home 2>/dev/null   # common app locations
cat /var/www/html/config.php wp-config.php .env 2>/dev/null     # web app and framework configs
```

## Shell history and user files

```bash
cat ~/.bash_history ~/.zsh_history 2>/dev/null                  # commands typed (often include passwords)
cat /home/*/.bash_history 2>/dev/null                           # other users' histories if readable
cat ~/.bashrc ~/.profile 2>/dev/null                           # aliases/exports that may hold secrets
```

## SSH keys and known hosts

```bash
find / -name 'id_rsa*' -o -name 'id_ed25519*' 2>/dev/null       # private keys
cat ~/.ssh/id_rsa 2>/dev/null                                  # a readable private key = login as its owner
cat ~/.ssh/authorized_keys ~/.ssh/known_hosts 2>/dev/null       # who logs in, and where they connect
```

A readable private key lets you SSH as its owner (locally or to another host); if it is passphrase-protected, crack it offline with `ssh2john` + John.

## Password records and backups

```bash
cat /etc/passwd                                                # user list; a hash in the 2nd field = legacy crackable creds
cat /etc/shadow 2>/dev/null                                    # hashes if readable (then unshadow + John/hashcat)
ls -la /var/backups /opt /srv 2>/dev/null                      # stray DB dumps, .kdbx, tar backups
find / -name '*.kdbx' -o -name '*.bak' -o -name '*.old' 2>/dev/null   # KeePass DBs and backup copies
```

## Use what you find

```bash
su <user>                       # try the password against each local account, including root
sudo -l                         # re-check sudo rights once you are the new user
```

Record where each credential came from (file path, line) and which account it unlocked. Cracked hashes and recovered keys are findings in their own right for the report, independent of the shell they led to.
