---
name: normalized-sbom-query
description: Read the normalised SBOM index - components, identifiers, versions, relations, and what identifiers can actually reach a database. Use as the entry point when triage focuses on a package. Never opens the image SBOM.
---

# Query the normalised SBOM

## What this holds, and what it does not

The approval loop works from `normalized.index.json`, not the image SBOM: 338 KB
against 66 MB, and nothing in the loop needs a file. Per component it carries
name, versions, purposes, purl and cpe candidates, whether any of them can reach
an advisory database, and a deferred reference to the detail that was removed.

It does **not** hold files, VEX statusments, or hashes of file contents. Those were
dropped on purpose. Ask `tools/aaa/broker.py files` or `broker vex` for them and the
request is logged.

## The distinction that matters most

`identifier_candidates` counts what is present. `has_usable_identifier` says
whether any of them can reach a database. These are different numbers and the gap
is large: on the reference image, 252 of 253 product components carry an
identifier and 36 carry a usable one.

`pkg:yocto` is a registered purl type with no advisory feed behind it. A CPE with
a wildcard vendor matches by luck. Neither counts as usable, and reporting
"identifier present" when asked "can this be checked" is the mistake this field
exists to prevent.

## Counting

Three populations, and the answer changes by a factor depending which is used:

```
433  package elements        recipe and package elements share names
374  unique component names
253  product components      excluding software_primaryPurpose == source
121  fetched source archives Yocto emits these as packages; not part of the product
```

State which population any count refers to. This has been got wrong repeatedly.

## Boundaries

- Never open the image SBOM directly; go through the broker so the access is
  recorded.
- Do not infer a component's producer. Yocto states none. `producer` holds hints
  — a homepage, a recipe layer — and calling a hint an assertion is how unknown
  provenance becomes a false claim.
- `relations` covers `dependsOn` between components only. Build-to-source edges
  live in the compiled-sources index.
