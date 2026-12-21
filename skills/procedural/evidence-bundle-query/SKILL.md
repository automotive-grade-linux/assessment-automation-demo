---
name: evidence-bundle-query
description: Ask whether a source path exists upstream, and read expanded recipe variables such as PACKAGECONFIG. Use before claiming anything about a file, and whenever a build variable is needed - the SBOM records those unexpanded.
---

# Query the evidence bundle

## Two questions, two sources

Confusing these inverts a verdict:

```
evidence bundle   does this path exist upstream at all?
compiled index    was this path compiled into the image?
```

"Exists but was not compiled" is evidence that the code is absent. "Does not
exist" means the derivation was wrong, and reading the second as the first turns
our own mistake into a false not_affected.

Always establish existence first.

## Expanded recipe variables

The bundle carries `PACKAGECONFIG`, `SRC_URI`, `HOMEPAGE` and `LICENSE` as
resolved at build time, captured from the build by `tools/yocto/recipe_vars.py`.

This matters because the SBOM cannot answer configuration questions. On
`core-image-full-cmdline` the SPDX output carries 101 `PACKAGECONFIG` entries, 74
of them non-empty, and 45 of those 74 are raw bitbake expressions —
`${@bb.utils.filter('DISTRO_FEATURES', 'ipv6', d)}`. So "was ssl enabled" is
answerable from the bundle and not from the SBOM.

**`recipe_vars: null` means nobody captured them.** It is not an empty
configuration, and no claim about what was built may rest on it — say the value
is unavailable and the record goes to `under_investigation`. `broker list`
reports `recipe_vars_captured` beside the values so the two cannot be confused.
Within a captured set the same distinction holds per variable: `null` is "the
recipe does not define it", `""` is "defined as nothing".

Capture is scoped to the components whose archive is in the frozen DL_DIR
snapshot, which is the same set the bundle has a manifest for. A component
outside it has no variables and no file list, and that is an answer.

## Access

Through `tools/aaa/broker.py` only:

```
broker exists  --component X --path p        does p exist upstream
broker list    --component X --pattern '*.c' the manifest, filtered
broker source  --component X --path p --run R read the file, logged
```

Scope is the components under assessment. A request outside it is refused, and
that refusal is an answer — existence cannot be confirmed, so no not_affected may
be proposed — not an error to work around.

Reading a file leaves a log entry. Cite files you read; a citation without a
matching entry is visible as such.

## Boundaries

- Never ask for the build tree, `DL_DIR` itself, or a path outside the bundle.
- A file is served only if it exists in the archive the build registered. A
  document that has since been replaced is refused rather than substituted.
- Absence of an archive for a component is a legitimate answer. Say so.
