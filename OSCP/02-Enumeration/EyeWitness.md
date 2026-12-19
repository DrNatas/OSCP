---
title: EyeWitness
description: This mock report deliberately lacks screens/app.png.
tags:
  - oscp
  - enumeration
---

# EyeWitness

[[OSCP/01-Pen Test Planning, Recon, and Scanning/README|Planning guide]] · [[OSCP/02-Enumeration/README|Enumeration]]

## CLI practice — check a screenshot report for missing files

```bash
command -v eyewitness
report=$(mktemp -d)
mkdir "$report/screens"
printf '%s\n' '<img src="screens/app.png">' > "$report/report.html"
grep -o 'src="[^"]*"' "$report/report.html" | cut -d '"' -f2 |
while IFS= read -r file; do
    test -s "$report/$file" || echo "Missing or empty $file"
done
```

This mock report deliberately lacks `screens/app.png`. The check covers double-quoted local image paths. A missing file explains why a screenshot might fail to display.

## Review web screenshots and redirects

EyeWitness produces visual records of web pages. Treat each screenshot as a view of one URL at one time.

Keep the requested URL, final URL, page title, capture time and screenshot together. Include the scheme and port. Redact session identifiers and personal data from report copies.

**Example** — Two hostnames display the same sign-in screen. They may use a shared identity provider. Preserve both original URLs and the redirect destination so the report does not merge distinct applications.

A blank screenshot may reflect a rendering failure. Record the capture error alongside it.

## Report contents

Alongside screenshots, the report can include HTTP headers and possible default-credential warnings. Treat automated flags as unverified observations.
