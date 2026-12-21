# How far identifiers reach

*A Japanese version of this page is at [日本語](../../ja/findings/identifiers/)*

This page holds the result of measuring whether the identifier problem can be fixed mechanically. It gives, together with the denominators, how far the identifiers on shipped components reach into an advisory database, whether rewriting a purl increases that reach, and what synthesising a CPE for a component with no identifier produces. [Bases and denominators](index.md#populations) is canonical for the definitions of the denominators, and [identifiers and identity](../design/identity.md) states the reasons behind the design.

## The identifier that every shipped component has {#reach}

For the shipped components of the reference build, the identifier candidates and the counts for reach come out as follows.

| What was measured | Count | Denominator |
|---|---|---|
| Carries at least one identifier candidate | 435 | 435 |
| Carries an identifier that can reach an advisory database | 31 | 435 |
| Carries more than one candidate | 419 | 435 |
| Carries no purl at all | 0 | 435 |
| CPE `vendor` is `*` (CPE strings on shipped components) | 400 | 451 |

Existence and reach are two separate matters. All 435 shipped components satisfy Component Identifiers in CISA 2026 Minimum Elements, whereas only 31 of them carry an identifier that can reach an advisory database.

More candidates do not increase the reach. Yocto emits several candidates for 419 shipped components, yet what decides the reach is a constraint on the consuming side. That the format is not what decides this is stated by [identifiers and identity](../design/identity.md#consumer-limit).

The `curl` recipe element, for example, carries seven candidates. They are `pkg:yocto/core/curl@8.19.0` and six CPEs, whose vendors are `curl`, `libcurl`, `haxx` and `daniel_stenberg`.

## The figures with purl strings as the denominator {#by-string}

Because the figure moves depending on whether components or strings are the denominator, state which of the two was used before quoting it.

Of the 625 purl strings across all 771 components, 602 are `pkg:yocto` (96.3%, denominator 625). Of the 643 CPE strings, 551 have the vendor `*` (denominator 643).

The same fact comes out as 400 (denominator 451) with components as the denominator, and as 551 (denominator 643) with strings as the denominator. A figure copied across on its own cannot be compared.

## The reach that rewriting a purl obtains {#purl-rewriting}

All three investigations ran against Grype 0.117.0, with database v6.1.9 built `2026-08-27T09:17:14Z`.

Which shapes match in the first place was measured with `curl 7.61.0`, a version that many CVEs apply to. Several formats were written into one SPDX 2.3 document and handed to the same scanner.

| Identifier written | Matches |
|---|---|
| `pkg:yocto/core/curl@7.61.0` | 0 (no ecosystem, so no matcher) |
| `pkg:generic/curl@7.61.0` | 0 (also 0 with `--add-cpes-if-none`) |
| `pkg:conan`, `pkg:github`, `pkg:npm`, `pkg:cargo` | 0 |
| `cpe:2.3:a:*:curl:7.61.0` | 60 (`cpe-match`, wildcard vendor) |
| `cpe:2.3:a:haxx:curl:7.61.0` | 59 (`cpe-match`) |
| `pkg:deb/*`, `pkg:rpm/*`, `pkg:apk/*` | 0 (unless a distro is claimed) |

Converting a purl reaches nothing, and because the only format that can reach an advisory without an additional claim is a CPE, giving "conversion" a concrete meaning turns it into a decision about the vendor. Reformatting a string does not close the gap.

## A distro purl as a claim about somebody else's product {#distro-claim}

Once `--distro` is given, every OS package purl matches, and the namespace in the purl itself is ignored.

| Identifier written | `--distro rhel:8` | `--distro debian:10` |
|---|---|---|
| `pkg:deb/debian/curl@7.61.0` | 61 (namespace `redhat:distro:redhat:8`) | 50 (namespace `debian:distro:debian:10`) |
| `pkg:rpm/redhat/curl@7.61.0` | 61 (namespace `redhat:distro:redhat:8`) | 50 (namespace `debian:distro:debian:10`) |
| `pkg:deb/debian/curl@7.64.0-4` | 23 | 40 |

Three things follow. The ecosystem written into the purl decides nothing, and a `pkg:rpm/redhat/...` can take its answer from the Debian tracker. The count depends on the distro that is claimed.

The version that comes back is the Debian `7.61.0-1`. The upstream release carries a different version number. Because the distro revision string affects the verdict, the Yocto version ends up compared against somebody else's versioning scheme.

Claiming `debian:10` for a Yocto image amounts to emitting a false statement about the product. The consequences lean the unsafe way as well, since another distro's "fixed in 7.61.0-1" can conceal a CVE this build does carry.

One point about this goes upstream, since the behaviour by which Grype ignores the purl namespace and follows `--distro` belongs on that project's tracker. A caller that passes `pkg:rpm/redhat` and obtains Debian data holds no means of confirming it other than reading `vulnerability.namespace`.

Recall after shipping puts the same mapping to a different question, and that measurement sits in [recall after shipping](recall.md#post-ship-recall).

## The result of synthesising a CPE for components with no identifier {#synthesised-cpe}

For the 404 shipped components that carry no identifier, two shapes were offered, namely `cpe:2.3:a:*:<recipe>:<version>` and `cpe:2.3:a:<recipe>:<recipe>:<version>`. That comes to 808 entries, and the result was recounted in units of components.

```
578 matches (duplicates included. 560 on a wildcard vendor, 18 on vendor = product)
176 of the 404 components matched something
560 (component, CVE) pairs
    459  the primary assessment already reports it
     98  the same CVE is already on a sibling subpackage of the same recipe
      0  attributable to a different recipe
      3  a CVE the primary assessment does not contain at all
```

Two of the remaining three carry their meaning as a lesson rather than as something useful.

- `CVE-2022-21227` is `cpe:2.3:a:ghost:sqlite3:*:*:*:*:*:node.js:*`. It matched because the npm package `sqlite3` was registered with a wildcard vendor. It is a pure collision of names.
- `CVE-2013-4577` is `cpe:2.3:a:gnu:grub:-:*`, a Debian packaging patch whose CPE version is `-`. The product is accurate, while the finding does not apply to this build.

No usable finding was added, although a difference appears once this is compared with a route that rests on evidence. `openssh`, for instance, resolves to the vendor `openbsd` from the `SRC_URI` host in the frozen bundle, and it matches 19 times. This route carries no collision, and establishing a vendor rather than guessing one is what separates evidence from noise.

Because 228 of the 404 matched nothing at all, what that means is that the scanner does not recognise the name. Reading this as "no vulnerability" lets a missing identifier conceal an undetected vulnerability. It therefore breaks invariant 4 at the point where it is easiest to break.

## Counts per confidence tier {#three-tiers}

Deriving the tier of every match from what the scanner itself reports, the matching on the reference build comes out as follows. What the derivation rested on is what the scanner recorded about its own matching. It was not derived from the file that gets distributed.

| Tier | Count | What matched |
|---|---|---|
| `identity` | 122 | a CPE with a real vendor |
| `weak` | 2,566 | the name matched and nothing else did |
| `lookup` | 0 | the route that claims to be another distro's package |

Of the 2,688 matches, 2,566 of them, which is 95% of the crosscheck, are a name-only match. By count `weak` exceeds `identity`, and the cause of that lies in Yocto's own identifiers. The matching machinery of Grype is not what decides it. Because the SBOM emits `cpe:2.3:*:*:<product>` with the vendor unspecified, almost every match arrives on the product name and the version.

This run holds no `lookup` finding, because nobody has approved a mapping that claims a distro.

Most name-only matches are resolved ahead of any inference. That is because `tools/aaa/reconcile.py` resolves 2,815 of the 2,997 findings as wildcard CPE collisions, working from Grype's own `matchDetails`. The breakdown sits in [the result of one generation](generation.md#resolved-before-inference).

What was obtained with an identifier that evidence supports is these 122 `identity` matches. That is where the reason for keeping a registry lies, and a mapping approved together with evidence moves a finding from the `weak` row to the `identity` row. The only trustworthy conclusion about this build is the `identity` row.

[Vocabulary](../reference/vocabulary.md) is canonical for the definitions of the tier values.

## The two consequences that a program enforces {#enforced-consequences}

`tools/aaa/gate.py` never puts a `lookup` finding below `under_investigation`. Naming a component as another distro's package leaves nothing behind but that distro's patch state.

Because no mapping that claims a distro is approved, `--scan-lookup` is not passed, and the ceiling rule holds even on a run that does not pass it.

On the previous build this rule moved 18 findings. Those are the ones that would otherwise have been recorded as `affected`. Among the scanner findings, one whose CVE is named by a patch that build applies is reported together with the patch. It is not recorded as `affected`. On the reference run, 17 findings hold evidence that contradicts the default proposal.

[Recall after shipping](recall.md#patch-named-cves) is canonical for the count of CVEs that patches name.

## One package emitted per component {#package-per-component}

The two tables above are derived from the era when one package was emitted per identifier candidate. Since then one package is emitted per component, with every identifier that component holds added to it.

The reason for the change was measured before and after on the previous build `254dd66f04c7e6e7`. The right-hand column is run `254dd66f04c7e6e7-gen2`, manifest `sha256:bc96bbef45a41e2be715f8cc384ae12d3ae6fbeff775945f556d1c6d8523ccec`.

| What was measured | One package per candidate | One package per component |
|---|---|---|
| Packages in the SPDX 2.3 output | 1,268 | 617 |
| Scan matches | 2,976 | 2,891 |
| Findings carrying a purl | 0 | 2,891 |
| Matches from a guessed language ecosystem (`github:language:*`) | 20 | 0 |
| `needs_reconciliation` | 154 | 107 |
| Proposed `under_investigation` | 38 | 37 |

The left-hand column cannot be re-derived from this repository. Changing the output demands a re-scan, and the snapshot that held the scan from before the change was deleted at the point the later version was made. Because a dated snapshot is immutable, the old figures stay here as a record and stay out of the artefacts.

Measuring the same three items on the reference build gives 617 packages, 2,922 matches and 107 for `needs_reconciliation`. The package count agrees because the image holds the same number of components, whereas the match count moved because the advisory data moved on.

Splitting packages per candidate keeps a VEX statement from reaching a finding. Grype matches the product of a VEX statement against the purl of the package the finding is written on. When the candidates are written onto separate packages, a finding written on a CPE-only package carries no purl. The 0 that `tools/aaa/vex_consumer.py` reported was therefore a problem in the output, with no cause on the consuming side.

Expanding per candidate manufactured collisions as well. All 20 matches distributed from a guessed language ecosystem are false positives, and 17 of those are Grype reading the Yocto recipe `tar` as the npm package of the same name. Writing the `pkg:yocto` purl explicitly onto the package stops the guess.

CycloneDX cannot express this, and because a component there can hold only one `purl` and one `cpe`, SPDX 2.3 is what gets used at the scanner boundary.
