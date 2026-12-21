---
name: compiled-index-query
description: Query the compiled-sources index for a component — whether compiled sources were enabled, whether the entry passes its sanity check, and whether a given path is present. Use before making any claim about whether code was compiled.
---

# Query the compiled-sources index

## Answer three questions, in order

1. **Was it enabled?** `components[<recipe>].compiled_sources_enabled`. If false
   or null, nothing else in the entry supports a claim about compilation. Say so
   and stop.
2. **Does the entry look like a source tree?** Check `features` against
   `policy/triage-policy.yaml`. A flat list of a dozen paths with no
   compiled-language extensions is a list of fetched tarballs and patches.
   Upstream accepts such a list as authoritative; we do not.
3. **Is the path present?** Compare on basename, then require the relative path
   to be a suffix of a recorded path. `tools/aaa/gate.py` implements this; prefer
   calling it to reasoning about paths by hand.

## What a negative answer means

"The path is not in the index" means exactly one of:

- the code was not compiled, **if** questions 1 and 2 both passed
- we do not know, otherwise

Never report the second as the first. This is the failure mode the project was
built to prevent, and it is easy to fall into because both cases look identical
in the data.

## Boundaries

- Never answer "the path is not in the index" as "the code was not compiled"
  unless questions 1 and 2 both passed. That substitution is the failure this
  whole design exists to prevent, and it is easy to make because both cases look
  identical in the data.
- Never widen the question. This index says what was compiled; whether a path
  exists upstream at all is the evidence bundle's answer, and confusing the two
  inverts a verdict.
- Never treat a missing `compiled_sources_enabled` marker as an open question. The
  condition is that it was enabled, and absence does not satisfy it.
- Report the component class used for the sanity check. Upstream applies one only
  to the Linux kernel, so which check ran is part of the answer.
