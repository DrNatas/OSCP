---
title: Image audit
description: Checked 2026-10-08. Screenshots stay at the point in each note where
  they were originally referenced. No replacement or evidence image was fabricated.
tags:
  - oscp
  - images
  - audit
---

# Image audit

Checked 2026-10-08. Screenshots stay at the point in each note where they were originally referenced. No replacement or evidence image was fabricated.

## Repaired local links

- Two exploit README images now use the existing `screenshots/1.png` and `screenshots/2.png` files.
- Seven screenshot embeds in the local HTB notes now use explicit relative image paths, so they resolve in Markdown previews as well as Obsidian.
- Removed one malformed duplicate image embed in TombWatcher; the adjacent intended placement remains marked for restoration.
- No image files were deleted or moved.

## Missing local originals

Ten distinct files are absent from the checkout. They were also not found in repository history or a filename search of Documents and Downloads. Twelve original placements are marked in the notes because two images appeared at more than one relevant step. Restore each original to its destination below, then replace the missing-image notice with a relative image embed.

| Note                                                   | Original reference                             | Restore destination relative to note   |
|--------------------------------------------------------|------------------------------------------------|----------------------------------------|
| [[Writeups/HTB-Machines/Voleur|Voleur]]           | `/Images/voleur/svc_ldap_to_restore_users.png` | `images/svc_ldap_to_restore_users.png` |
| [[Writeups/HTB-Machines/Voleur|Voleur]]           | `/Images/voleur/generic-write-lacey.png`       | `images/generic-write-lacey.png`       |
| [[Writeups/HTB-Machines/TombWatcher|TombWatcher]] | `/Images//TombWatcher.png`                     | `images/TombWatcher.png`               |
| [[Writeups/HTB-Machines/TombWatcher|TombWatcher]] | `/Images/alfred-tombwatcher.png`               | `images/alfred-tombwatcher.png`        |
| [[Writeups/HTB-Machines/TombWatcher|TombWatcher]] | `/Images/WriteSPN.png`                         | `images/WriteSPN.png`                  |
| [[Writeups/HTB-Machines/TombWatcher|TombWatcher]] | `Images/infra-to-ansible.png`                  | `images/infra-to-ansible.png`          |
| [[Writeups/HTB-Machines/TombWatcher|TombWatcher]] | `/Images/sam-to-john.png`                      | `images/sam-to-john.png`               |
| [[Writeups/HTB-Machines/Puppy|Puppy]]             | `/Images/puppy.htb/puppy-to-developers.png`    | `images/puppy-to-developers.png`       |
| [[Writeups/HTB-Machines/Puppy|Puppy]]             | `/Images/puppy.htb/puppy-dpapi.png`            | `images/puppy-dpapi.png`               |
| [[Writeups/HTB-Machines/theFrizz|theFrizz]]       | `/Images/theFrizz/TheFrizz.png`                | `images/theFrizz.png`                  |

## Unavailable remote attachments

All 62 unique GitHub attachment URLs returned HTTP 404 to the download request. Their original URLs remain linked at the exact screenshot positions in the notes. They could not be made available offline; an original export or accessible copy is needed. A 404 does not establish whether an attachment was deleted or requires different access.

| Note                                                                | Unavailable image placements |
|---------------------------------------------------------------------|------------------------------|
| [[OSCP/03-Initial-Access/Web/File-Upload-Attacks|FILE-UPLOAD-ATTACKS]] | 2                            |
| [[OSCP/03-Initial-Access/Web/Web-Applications|WEB-APPLICATIONS]]       | 1                            |
| [[Writeups/HTB-Machines/Administrator|Administrator]]          | 14                           |
| [[Writeups/HTB-Machines/Alert|Alert]]                          | 9                            |
| [[Writeups/HTB-Machines/Chemistry|Chemistry]]                  | 3                            |
| [[Writeups/HTB-Machines/Code|Code]]                            | 3                            |
| [[Writeups/HTB-Machines/LinkVortex|LinkVortex]]                | 3                            |
| [[Writeups/HTB-Machines/Nocturnal|Nocturnal]]                  | 1                            |
| [[Writeups/HTB-Machines/Planning|Planning]]                    | 1                            |
| [[Writeups/HTB-Machines/Sightless|Sightless]]                  | 11                           |
| [[Writeups/HTB-Machines/Support|Support]]                      | 5                            |
| [[Writeups/HTB-Machines/UnderPass|UnderPass]]                  | 9                            |

## Reconnected screenshots

Five previously unembedded screenshots were visually inspected and placed in the matching local notes:

- NanoCorp: hiring form beside web enumeration; HTB completion confirmation at the end.
- Checkpoint: HTB completion confirmation at the end.
- Reactor: ReactorWatch dashboard after the scan notes.
- Pirate: HTB completion confirmation at the end.

HTB completion confirmations are labeled as such; they do not substitute for terminal proof. Canvas and HTML-export assets retain their original paths. Website assets under `HTB/facts.htb/randomfacts/` and the Kali SVG are not target evidence screenshots.

## New screenshots

Use an `images/` folder beside the machine note and a caption that names the event. Example: `![Privilege escalation](images/02-privilege-escalation.png)`. Keep the note and its image directory together when moving or exporting. Screenshots can be reused at multiple relevant steps without duplicating the underlying file.
