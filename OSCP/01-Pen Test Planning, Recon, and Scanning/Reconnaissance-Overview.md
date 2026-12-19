---
title: Reconnaissance overview
description: Both inputs to comm must be sorted. The output old.example.test appears
  only in the inventory. Keep it outside the approved scope.
tags:
  - oscp
  - planning
  - recon
---

# Reconnaissance overview

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

## CLI practice — reconcile an inventory with written scope

```bash
work=$(mktemp -d)
printf '%s\n' app.example.test > "$work/approved"
printf '%s\n' app.example.test old.example.test | sort -u > "$work/inventory"
comm -13 "$work/approved" "$work/inventory" 
```

Both inputs to `comm` must be sorted. The output `old.example.test` appears only in the inventory. Keep it outside the approved scope.

## Track sources and asset ownership

Reconnaissance builds a picture of the environment. Passive research uses existing information. Active interaction generates traffic to the environment. Keep the source and date attached to each observation.

| Observation                          | What remains uncertain                                      |
|--------------------------------------|-------------------------------------------------------------|
| A name appears in an old certificate | Whether it still exists or belongs to the same organization |
| Two names share an address           | Whether they serve the same application                     |
| A page redirects to another domain   | Whether the destination is in scope                         |

Keep **observed**, **inferred** and **authorized** in separate fields. A discovered asset may be relevant without being approved for testing.

[[OSCP/02-Enumeration/External-Recon|External reconnaissance]]

## Common pitfalls

- **Out of scope** — breach lookups and third-party portals touch external services; confirm they're permitted before use.
- **Stale data** — OSINT shows what *was* exposed; always confirm live with an active probe.

## Ethics

> [!warning] Social-engineering ethics
> Never use fear, anger, or extreme emotions (accidents, injured children, job threats). No engagement is worth losing employee trust.
