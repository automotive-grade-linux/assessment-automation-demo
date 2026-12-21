---
name: prior-generation-lookup
description: Check what previous generations concluded about a component and CVE, and whether a human already approved it. Use before proposing anything, so a settled decision is not re-litigated.
---

# Look up prior generations

## Why this comes first

An assessment run is one of many against the same build. Re-deriving a conclusion
a human already approved wastes the scarce resource in the whole system, and
worse, silently changing one destroys the convergence measurement.

So before proposing: ask whether this `(component, cve)` has been decided, and on
what evidence.

## What to read

`previous_overlay` holds the statements of the last generation. `decision_corpus`
holds every human approval with the evidence set it rested on.

Three cases, and they are not the same:

| | meaning | what to do |
|---|---|---|
| not in either | never assessed | proceed normally |
| in the overlay, not approved | proposed, not yet decided | proceed; note the earlier proposal and whether it differed |
| approved, evidence unchanged | settled | **do not re-derive.** Report the approved decision |
| approved, evidence changed | inputs moved | proceed, and say explicitly which evidence differs |

The last case is why the corpus stores an evidence fingerprint rather than just a
verdict. A new conclusion from new inputs is not a regression; a new conclusion
from the same inputs is, and it needs explicit re-approval rather than being
absorbed.

## Recurrence is a signal

An item decided once and reappearing across generations means the correction went
to the wrong artefact — a Skill was adjusted where a registry entry was needed,
or a threshold moved where a mapping was wrong. Report recurrence; it is the
anomaly signal the convergence measurement depends on.

## Boundaries

- Never treat an earlier proposal as an approval. Only the corpus records
  decisions, and a proposal a reviewer never answered is not one.
- Never suppress a finding because a previous generation dismissed it without
  approval.
- Two clocks: the primary assessment's database revision is fixed for the build,
  ours moves per run. A difference from the last generation may be ours advancing
  rather than anything about the component.
