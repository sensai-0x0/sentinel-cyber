---
name: attack-lookup
description: Look up MITRE ATT&CK Enterprise techniques offline from the pinned STIX bundle, by technique ID (T1003.001) or keywords ("lsass memory"). Use whenever mapping behaviour to ATT&CK or checking a technique ID.
argument-hint: "<T1234.001 | keywords>"
allowed-tools: Bash(scripts/fetch-attack.sh:*), Bash(python3 -I scripts/attack_lookup.py:*)
---

1. Make sure the pinned bundle is present: `scripts/fetch-attack.sh` (idempotent; downloads to `.cache/attack/`).
2. Run `python3 -I scripts/attack_lookup.py '<query>'`, with the query in **single quotes**. Use only an ID
   or plain words (letters, digits, spaces, `.`, `-`, `&`); drop anything else, such as `$`, backticks, quotes or `;`.
   Never paste `$ARGUMENTS` into the shell unquoted or inside double quotes.
3. Report the best match(es) with ID, name, tactics, and platforms, and why each fits. Prefer
   sub-techniques. If nothing matches, try synonyms (e.g. "credential dumping" → "OS Credential
   Dumping") before concluding there is no match.
4. Answer from the bundle, not memory. Technique IDs and names change between ATT&CK versions.
