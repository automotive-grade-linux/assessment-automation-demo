---
name: severity-lookup
description: Read CVSS, EPSS and KEV from the frozen severity snapshot for queue ordering. Use only for priority. These signals answer how much to care, never whether a finding applies.
---

# Look up severity

## Priority only, never sufficiency

CVSS, EPSS and KEV answer *how much should a human care*. They do not answer
*does this apply*. A low-EPSS vulnerability that applies still needs a verdict,
so letting exploitation likelihood affect whether evidence is sufficient would
lose findings by importance rather than by evidence.

Never cite these in support of a status. They belong to `priority_score` and
nothing reads them from the gate.

## Absence means something different for each

The recurring mistake here, so it is worth stating flatly:

| | absent means | correct handling |
|---|---|---|
| EPSS | **unknown**, not zero | flag the record; the CVE is probably newer than the model run |
| CVSS | unknown | flag; some records carry no metrics |
| KEV | **not known-exploited** | this is an assertion; zero is correct |

Scoring an absent EPSS as zero sorts exactly the newest vulnerabilities to the
bottom of the queue. Records with incomplete priority signals carry
`priority_incomplete` and are reviewed in their own band, not at the end.

## The snapshot is the record

Read only from the snapshot the run manifest pins. EPSS is republished daily and
KEV changes without notice, so an unpinned reading cannot be reproduced and a
delta between generations becomes unattributable.

Guarantees differ per source, and the snapshot records which applies: CVSS comes
with the advisory pin, EPSS has dated files that can be re-fetched, and KEV
exists only as our copy.

## Boundaries

- Never fetch live values, even when the snapshot lacks a CVE.
- Report the snapshot's coverage alongside any ranking claim. "EPSS was unknown
  for N of M" changes how a ranking should be read.
