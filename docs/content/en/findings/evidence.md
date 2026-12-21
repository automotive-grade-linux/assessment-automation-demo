# Where the evidence came from

*A Japanese version of this page is at [日本語](../../ja/findings/evidence/)*

This page gives how far the affected files and the evidence bundle reach. What the derivation of affected files supplies is the input upstream demands, whereas the bundle is exactly what a Skill may look at. For the basis and the denominators, this page uses what [bases and denominators](index.md#baseline) fixes, unchanged.

## The share of affected files that resolved {#affected-files-coverage}

The provenance of the affected files was counted over the 555 distinct CVEs upstream had called Unpatched. The advisory data is the `registry/advisory/2026-08-31` snapshot, and the patch corpus is a pinned one.

| Subject | Residual CVEs | Resolved | Share |
|---|---:|---:|---:|
| `linux-yocto` and the kernel packages | 459 | 448 | 97.6% |
| everything else | 96 | 43 | 44.8% |
| total | 555 | 491 | 88.5% |

Outside the kernel, the majority of what resolved was obtained from a source other than `programFiles`. At the point where the `core-image-minimal` basis was measured, non-kernel `programFiles` could not be obtained for 30 CVEs, whereas on the reference build it comes to 6.

Taking as the denominator the CVEs of the records that stayed residual after the partition, the share becomes 550 out of 746, so state the denominator in use before quoting it.

## The breakdown by source {#affected-files-provenance}

The 491 that resolved break down by source as follows.

| Source | Kernel | Everything else |
|---|---:|---:|
| `cvelist_v5.programFiles` | 447 | 6 |
| `derived:fix_commit` (the pinned patch corpus) | 0 | 22 |
| `derived:advisory_text` (L2 read it from the text) | 1 | 15 |

Across the whole run, affected files resolved for 1,447 CVEs, which breaks down into 1,409 from `programFiles`, 22 from a fix commit and 16 from advisory text. The file count per CVE has a median of 1 and a maximum of 20.

What L2 extracted is kept in the `strength` field of `affected-files.json` as `weak`, so it is not treated as strong evidence. Strength is never flattened into "a file is present".

## The determinism of the derivation {#affected-files-derivation}

Because no model takes part in either the `programFiles` source or the fix-commit source, both of those derivations are deterministic. The role of the agent in a Skill is confined to the case where the advisory text is the only source.

What could be resolved deterministically comes out as follows.

- Deciding which commit is the fix. A backport makes one CVE cite between 5 and 8 patches, and because the file sets are identical, the union is taken.
- Excluding tests. `Lib/test/test_tarfile.py` and `Lib/tarfile.py` resolve by the shape of the path.
- Handling other forges. cgit and GitLab differ only in the shape of the URL, and because the shapes are finite and can be listed, a handler resolves them.

Fetching and deriving are kept in separate stages, so `scripts/prefetch-patches.py` fetches the commits and pins them while `tools/sbom/affected_files.py` reads the pinned corpus offline. Resolving with `programFiles` alone once the pinned corpus is deleted is the correct offline behaviour. A derivation that depends on a live fetch returns a different result when it runs into a GitHub rate limit.

One request about this derivation goes upstream. `sbom-cve-check` already consumes `programFiles`, yet it does not fall back to the references that a patch tags. Deriving affected files from a fix commit amounts to a candidate feature for upstream. It goes beyond something implemented as a private workaround. [Defects to report upstream](upstream.md#defect-02-source-list-provenance) holds the request.

## What stays unresolved concentrates in particular components {#unresolved}

The 53 unresolved non-kernel CVEs sit unevenly across components.

| Component | Unresolved CVEs |
|---|---:|
| `curl` | 19 |
| `expat` | 6 |
| `glibc` | 6 |
| `openssh` | 3 |
| 7 other components | 2 each |

The three components at the top account for 58% of what stays unresolved. The limiting factor is which fields a CNA fills in. A general property of an ecosystem is not what decides it.

## The bundle keyed by recipe {#bundle-keyed-by-recipe}

What the bundle uses as its key is the recipe. Of the 603 components of the reference build, keying by recipe covers 555, whereas a component name does not work as a key at all.

| Item | Keyed by name | Keyed by recipe |
|---|---:|---:|
| components of the 603 with a file manifest | 83 | 555 |
| recipes with a manifest | 81 | 158 |
| components with expanded recipe variables | 81 | 554 |
| git mirrors listed | 0 | 31 of 32 |
| paths in the bundle | 3,447 | 2,318,310 |
| bundle on disk | 1.1 MB | 26.0 MB |

A file name in `DL_DIR` cannot be tied to a component through a prefix of the component name. The 603 components resolve to 242 distinct recipes, and a prefix match detects only 83 of them. A `-native` or `-cross` variant shares the tarball of its target recipe under a name that fails to match.

The mirror tarball of a recipe fetched by git is named `git2_<host>.<path>.git.tar.gz`. Because some recipes fetch nothing at all, folding case and underscores still reaches no more than 91.

The exact mapping already exists in the normalised index. A component with a source purpose carries the file name of the archive as its own name. What names the recipe that fetched it is the namespace, and `spdxio.recipe_of` reads that. Of the 242 recipes, 160 hold a fetched source archive.

The remaining 48 survive for a legitimate reason. `base-files` and `core-image-full-cmdline`, for example, fetch nothing, whereas `binutils-cross-x86_64` holds a mirror tarball whose unpacked clone is absent from this machine.

## Listing the recipes fetched by git {#git-listings}

The recipes fetched by git are the half that matters, and `linux-yocto` sits among them. The 955 verdicts accepted on trust bear on that half as well, and [what the gate refused](gate.md#verify-direction-trust) holds the counts.

A `git2_*.tar.gz` is a bare repository in which no file tree exists. Because Yocto leaves the unpacked clone beside it at `DL_DIR/git2/<host>.<path>`, `git ls-tree -r <revision> --name-only` lists it in place. For the kernel it lists 91,327 paths in 5.3 seconds, and it never opens the 3.7 GB tarball once.

The revision has to be obtained from the build, since reading `SRCREV` on its own falls short. Because `linux-yocto` fetches two repositories and gives each of them a name through `SRC_URI`, it holds no plain `SRCREV`, and `bitbake-getvar SRCREV` returns `INVALID`.

The revision of a named entry is `SRCREV_<name>`, which is why `tools/yocto/recipe_vars.py` reads `SRC_URI` first.

The kernel is reached through two repositories. `linux-yocto.git` gives 91,327 paths and `yocto-kernel-cache` gives 1,695, and both are listed together with their revision.

## The expanded recipe variables the SBOM cannot supply {#recipe-vars}

Because the SBOM carries `PACKAGECONFIG` unexpanded, an expanded recipe variable cannot be obtained from the SBOM. [The compiled-sources setting](compiled-sources.md#unexpanded-variables) holds the counts.

`tools/yocto/recipe_vars.py` runs `bitbake -e` once per target recipe and reads the value after expansion. This processing, which takes about 7 minutes over 81 recipes, is why this tool demands bitbake.

A variable that cannot be obtained is kept in the log as `null`. The reason `{}` is avoided is that it reads as "nothing is enabled", and a justification then gets built from that reading.

A procedural Skill and `policy/evidence-requirements.yaml` both cite the bundle as the source of `packageconfig_state`. The requirement for `vulnerableCodeNotInExecutePath` rests on that field.

## The bundle that the registration digest covers {#bundle-digest}

The bundle is covered by the registration digest. `registration_digest` includes the index of the bundle, and `registration.json` lists the bundle as an artefact.

`tools/aaa/broker.py` verifies the chain before it serves anything. What the index is checked against is its own digest, while what a per-component manifest is checked against is the digest the index kept in its log.

Copying the bundle into the registry amounts to no attestation on its own. That is, a bundle swapped after registration cannot pass all of the downstream checks, and it has to fail somewhere.

The digest is computed in two places, here and in `scripts/fetch-pinned-inputs.sh` which verifies it, and both of them call `tools.aaa.register.digest_for`.

An archive is hashed before any byte of it is served. While `DL_DIR` survives, reading an artefact re-fetched after registration straight through would log it under the digest the bundle captured. An unregistered file would then be cited as evidence.
