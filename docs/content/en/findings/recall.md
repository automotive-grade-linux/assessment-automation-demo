# Recall after shipping

*A Japanese version of this page is at [日本語](../../ja/findings/recall/)*

This page holds the result of measuring what newly comes out of a recall after shipping. The primary assessment is frozen at build time, whereas the advisory data is never frozen. It gives the route that re-checks an image without a rebuild, the counts that route returns, and how the same route handles versions. [Bases and denominators](index.md#populations) is canonical for the definitions of the denominators.

## What a distro claim produces in a recall after shipping {#post-ship-recall}

The judgement of using a mapping that claims a distro to set a status was refused, and that measurement sits in [how far identifiers reach](identifiers.md#distro-claim). Because detecting candidates is a separate question, the one that carries meaning after a product has shipped is the latter.

Because registration has frozen the content of the build, no rebuild is needed. Once a distro is given, the route reaches even components that cannot be offered to a scanner as they stand.

As a simple mapping, the recipe name of each shipped component is given as a Debian source package. One entry per component is processed using `--distro debian:12`.

```
435 shipped components, 104 distinct recipe names
44 of the 104 recipe names matched something, 443 (recipe, CVE) pairs
    370  the primary assessment already reports it for that recipe
      2  it reports it against a different recipe
     71  it does not contain it at all
```

The 71 that carry real value break down as follows.

| Group | Count | Content |
|---|---|---|
| Added after the database the build pinned | 4 | `CVE-2026-19499`, `-19542` (glibc), `-53613`, `-53615` (util-linux). The primary assessment could not have known them |
| Out of range in our own pinned data | 1 | Mechanically excludable |
| The CVE's product is not the recipe | 66 | Debian attributes a CVE to its source package; NVD keys on the product the code is in |

The reason the last row is where the substance lies becomes clear from an example. `CVE-2014-0236`, which carries `cpe:2.3:a:php:php` in NVD, has its bug in the `libmagic` bundled into PHP, and Debian records it against the `file` source package.

Whether this `file` recipe is affected is a question about shared code that a name match does not settle. The layers above L1 exist precisely in order to deal with a problem of this kind.

The classification of the 71 therefore splits into 5 that can be resolved mechanically, 66 that demand a judgement, and the 4 additions that give a recall its justification.

Because those 4 are what the primary assessment could not have known, that is where the value of this route lies. The 66, by contrast, are a difference of attribution, so the recall has not increased the vulnerabilities of this build.

## Obtaining the CVEs that patches name {#patch-named-cves}

Yocto's own patches are a mechanical suppression signal that takes effect after the build.

The lightweight `yocto.json` carries no patch reference on any of the 20,741 issues. `tools/yocto/recipe_vars.py` records those references, which sit in the expanded `SRC_URI`, into the frozen bundle. What the build applied patches to is therefore obtainable after the build, with no build tree.

```
28 of the bundle's 555 components name a CVE in a patch, 87 CVE references
unzip-native 15, expat 12, busybox 8, openssh 7, curl 6, gawk 4, gnutls 4, qemu-native 4
```

Where a patch on a component identifies a CVE, the patch has been applied in this build, so the evidence is the patch itself.

Of those 87 CVE references, 25 appear nowhere among the 20,556 distinct CVEs the primary assessment considered. The figure comes from matching the registered `patched-cves.json` directly against the `sbom-cve-check` output of the same build. These 25 are the state in which a patch names a CVE while the primary assessment does not know that CVE. Because the patches have been applied, they are evidence sitting outside the population the primary assessment worked on. They are not treated as residual candidates.

When `tools/yocto/patch_cves.py` emits this as a registered artefact, it implements both of upstream's rules. It reads both the filename (`.*(CVE-\d{4}-\d{4,})`, case-insensitive, last match only) and the lines of the patch body that begin with `CVE:`.

Checking the filename alone gave 47 CVEs across 14 components on the previous build. Reading the contents as well moves busybox from 5 to 8 and gnutls from 3 to 4, and the time this processing demands is 0.2 seconds. Because the artefact is included in `registration_digest` and pinned as a manifest input, a later generation reads it as evidence.

One of the remaining limits is that the naming is no more than a Yocto convention. The other is that `recipe_vars` exists for 554 of the 555 components the bundle covers, which falls short of reaching all 603 components in the registry. The remaining 48 are the ones whose archive cannot be matched, and that breakdown sits in [where the evidence came from](evidence.md#bundle-keyed-by-recipe).

## A distro revision as a source of missed detections {#version-rounding}

Both of the questions about conversion were settled by measurement. One of them is which way a version gets rounded, and the other is how many times the mapping is paid for. Neither was decided by preference.

The measurement offered `curl` to Grype as a Debian package. With `--distro debian:12` given, only the version string was varied for the same upstream release.

| Version written | CVEs returned |
|---|---|
| `7.88.1` | 53 |
| `7.88.1-10+deb12u14` | 28 |
| `7.64.0` | 97 |
| `7.64.0-4` | 92 |
| `7.64` | 97 |

The 25 findings that disappear between the first two rows are the ones Debian fixed in the course of packaging. These are statements made for the Debian package. Carried over to a Yocto build of the same upstream release, they turn into undetected vulnerabilities.

A `lookup` version is therefore rounded down to its numeric core, which removes the distro revision. Every suffix sitting above the core is removed as well, in dpkg or rpm ordering, for example `10.3p1` to `10.3` and `2.43+git` to `2.43`. Because rounding down can only add findings that might apply, raising the stated risk needs no approval.

As the cost, a CVE affected by a version update above the numeric core cannot be detected on this route. The identity route covers that case.

A version that carries no numeric core at all, such as an `AUTOREV` git hash, is not offered on this route, because comparing it against a distro version carries no meaning.

The identity route keeps the exact version. Because it compares a CPE carrying a real vendor against the upstream version range, the version of this build is a legitimate claim there. Rounding in either direction comes out wrong on this route.

## The identity that the registry preserves {#identity-not-version}

Identity stays unchanged after a vulnerability database is republished, and it stays unchanged when the same component is built at a different version. The registry therefore preserves identity alone.

For example, the registry held `pkg:github/besser82/libxcrypt@v4.4.36` while the build shipped 4.5.2. Applied as it stands, that would pass the wrong version to the scanner and treat the component as identified at the same time.

The version is therefore removed into the provenance at the point of input, and supplied from the value in the build at the point of output. Because the approved knowledge extends to the shape of the tag, that shape is preserved as well (`@v4.5.2`).

## An identifier reused after a single approval {#identity-paid-once}

Three states keep a component out of the inference queue, and the third of them is the ceiling on cost.

```
already identified by the build       31
mapped in the registry                 1   <- libxcrypt. The registry holds 2, and 1 applies to this build
looked at and unresolved               0   <- "nothing found" is a result, and it is recorded
not looked at                        404   <- the whole queue, ordered by residual CVEs
not shipped                          336   <- not a subject
```

Without the third state, an unresolved component would incur the cost of a model call every generation, for ever. With it, resolving identity pays for 404 calls once, so no further payment arises per generation.

Another image sharing a component inherits every mapping already approved. The cost is decided by the number of components, and it is not decided by the number of runs.
