# Three layers of validation

*A Japanese version of this page is at [日本語](../../ja/sbom/validation/)*

The three layers of validation separate the claim that `normalized.spdx.json` is valid according
to who makes it. This page states what each of the three layers tests and what the validation
tool does not check. It also records how many upstream defects are repaired mechanically, and
what had to be fixed before the subset became a valid document.

## The three layers and the failure each one detects {#three-layers}

The three layers each detect a different failure. The first layer checks our reading of the
specification, the second takes the judgement of an SPDX implementation, and the third confirms
that the document was not edited after extraction. In other words, what the three layers check
are three separate claims. This structure does not test the same claim three times.

## Layer one — `normalize.py` itself {#layer-1}

`tools/sbom/normalize.py` tests its own output before writing it on every run, so a failing test
raises an exception and emits nothing.

| Test | What it catches |
|---|---|
| Every reference resolves inside the document | A subset that dropped what a kept element references. The validator rejects the whole document |
| Every Element carries a `creationInfo` | An SPDX 3.0.1 requirement, easy to forget on an element we authored |
| No id was minted | A VEX join that comes apart in silence |
| Every element of CISA 2026 Minimum Elements is complete or declared a known unknown | Partial satisfaction passing as neither |

The fourth row of the table is what forces a gap to be declared. That row lets Component Hash
pass at 0/435 because `known_unknowns` carries the declaration, whereas a document with that
declaration removed does not pass.

## Layer two — spdx/tools-java {#layer-2}

`tools/sbom/spdx_validate.py` asks spdx/tools-java 2.0.7 the same question. Our own tests show
our reading of the specification, whereas the validator is independent of that reading. That
independence is what matters, so layer two is never substituted by our own tests.

The command that invokes this query is `Verify … JSONLD`. Because the jar is a pinned input
(`AAA_SPDX_TOOLS_JAR`,
`sha256:bf99a8b2ffbea238c1451c6b4be568870f18b4aac93d0dbff755f2b0b7ce43f3`), this run reaches no
network. Recording the sha256 of the jar and of the document lets the same validation be
reproduced later.

This validation runs before registration, because an invalid document must not become a
registered build. The verdict travels to the registry as `spdx-validation.json` and is covered
by the `registration_digest`, so a registration that never passed validation and a registration
with only the verdict substituted are both impossible to produce.

What the verdict uses is the positive line `This SPDX Document is valid.`. A tool that validates
nothing and exits 0 is no evidence of validation, so the exit status alone is not enough.
The exit statuses of `Verify` were measured as 0 for a valid document, 1 for a parse exception,
and 1 for a missing file. They agree with the verdict in each case, although the positive line
is still required.

A missing jar is treated as a failure instead of a skip, because a run that validated nothing
must not look like a run that passed.

What this validation targets is the normalised SBOM alone. On the reference build, 1,154,325
bytes took 3 seconds and returned `This SPDX Document is valid.` with exit 0.

This validation is not applied to the image SBOM, which at 1 GB with 1.6 million elements does
not finish in half an hour even on a 40 GB heap, and which would assert something about a
document no recipient receives. The repairs are applied by `normalize.py` while it streams, so
testing its output covers the state after the repairs. The whole-document path in
`tools/sbom/sanitize.py` exists for investigating an upstream defect one abort at a time, so it
never runs as a stage.

## Layer three — `register.py` {#layer-3}

What `tools/aaa/register.py` runs at registration and afterwards is the recomputation of
`content_digest` and the comparison against it. Where the values disagree, it refuses the
registration as edited after extraction.

`registration_digest` covers both the extraction and the normalised artefacts, so the
downstream `scripts/fetch-pinned-inputs.sh` recomputes and verifies it when unpacking into a
run.

What stays outside the digest is the timestamp, the hostname, and `locations`, which is where
the artefacts were sitting. A location is a property of a machine, so it is left out of the
properties of a build. While these were inside the digest, extracting the same deploy directory
through a different path changed the build id, and an assessment that cited the old id stopped
resolving.

## What the validator does not check {#what-the-validator-does-not-check}

The range tools-java checks leaves out licence expression syntax. Where one element of a passing
document is patched to carry `GPL-2.0-only or Apache-2.0`, whose operator is lower case and
therefore invalid, tools-java 2.0.7 still returns `This SPDX Document is valid.` with exit 0.
That expression syntax is not validated on the 3.0 JSON-LD path.

The licence operator defect is therefore invisible to the reference validator. It surfaces only
where an element IRI, derived from the same string, collides with its upper-case variant. A
build that holds several recipes can pass validation and ship an invalid expression unnoticed.

**"Valid" therefore means no more than "readable as SPDX".**
This defect is one for Yocto to fix, and no expectation is placed on detection by the consuming
side.

## Mechanical repair of upstream defects, with the counts recorded {#upstream-repairs}

The Yocto SBOM does not pass an SPDX validator as it stands. Therefore `normalize.py` applies
the repairs in `tools/sbom/sanitize.py` while it streams, and records each count into
`upstream_repairs` in the index.

Leaving the count behind instead of fixing it silently is the point of this repair. If no count
were recorded, a defect that should be reported upstream would disappear along with the repair.

| Repair | Before | After | Whose defect |
|---|---|---|---|
| `license_expression_operator_case` | 13 | 0 | Yocto. The recipe `LICENSE` string passes through, so `or` reaches the expression |
| `license_iri_operator_case/spdxId` | 13 | 0 | A consequence of the same |
| `license_iri_operator_case/to` | 165 | 0 | A consequence of the same |
| `duplicate_license_expression_merged` | 3 | 0 | A consequence of the same |
| `unknown_extension_dropped_for_the_validator` | 100 | 100 | tools-java. It cannot skip the SPDX 3.0.1 extension mechanism. This workaround is lossy |

"Before" is build `d39ec743a79d8f27` (image SBOM `sha256:ae38ec24…`, 1,061,647,340 bytes), and
"After" is the reference build `a10555c9a3c6b520` (image SBOM `sha256:25d2aeda…`,
1,092,575,205 bytes), which is registered. Therefore what the "After" column gives is a value
read from the registered artefact. That value did not come from running the experiment a second
time. That leaves only one entry in `upstream_repairs` of the reference build, which is
`unknown_extension_dropped_for_the_validator: 100`.

The defect before the repair comes from the recipe `LICENSE` string reaching
`simplelicensing_licenseExpression` unconverted. Such a recipe, stating
`GPL-2.0-only or Apache-2.0`, produces that string as an expression. Because the SPDX licence
expression grammar writes operators as `AND`, `OR` and `WITH` in upper case, so `or` is not
read as an operator and the expression is not valid.

An element IRI is derived from the same string, so duplicate elements differing in case arise,
for example `..._OR_...` beside `..._or_...`. Three such pairs were in `linux-libc-headers` and
`qemu-native`. Since tools-java folds IRIs case-insensitively, it
reports `Object URI …/license/3_28_0/GPL-2_0-only_or_Apache-2_0 already exists.`. An IRI is
case-sensitive, though (RFC 3986 §6.2.2.1), so those pairs are treated as distinct elements and
the document is lawful on this point.

The upstream fix is an oe-core patch that canonicalises where the expression is written. That
patch routes `oe.sbom30.ObjectSet.new_license_expression()` through
`oe.spdx_common.canonicalize_license_expression()`, which makes operators upper case and writes
every operand the SPDX licence list recognises as the list writes it. Upstream's own unit test
is `meta/lib/oeqa/selftest/cases/oelib/spdx_common.py`.

The main source of the defect is the `SPDX-License-Identifier` tags scanned out of source files.
The recipe `LICENSE` string contributes less to the defect than the tags do. Those tags are
used as written and are hand-written upstream.

Canonicalising operands as well as operators is wider than this repository asked for. An
element IRI is derived from the whole expression, so the duplicate-element problem required it.
As a result, `zlib` becomes written as `Zlib`.

The 100 unknown extensions are the result of Yocto using the SPDX 3.0.1 extension mechanism as
intended. Since 100 packages carry `is-native` through
`https://rdf.openembedded.org/spdx/3.0/recipe-extension`, nothing in the document is wrong here.
That workaround in `sanitize.py` removes information, so it is counted separately. In other
words, the repairs that remain necessary are only for a problem whose cause lies outside Yocto.

## What was fixed before the subset became a valid document {#subset-defects}

The defects the repairs target come from upstream, whereas producing a subset itself creates
defects of another kind. Such a subset, keeping an element and dropping what it references,
leaves a dangling reference. When the validation tool detects that state, it rejects the whole
document. That behaviour does not stop at rejecting only the offending element.

What had to be fixed before the subset became a valid document was the following. Five licence
expressions referenced a `CreationInfo` that had been left behind. Each `CreationInfo`
referenced an `Organization` and a `Tool` that had been left behind. A further 1,096
relationship endpoints pointed at packages excluded from the distributable subset.

Separately, 2,289 dependency relationships were created here instead of being carried from
upstream, so none of them held the `creationInfo` that SPDX 3.0.1 requires of every Element.
Upstream's `dependsOn` elements are therefore carried through verbatim instead. That change
rules out generating a derived edge anew. The carrying keeps the id and the provenance
upstream's, so there is no need to fabricate a `creationInfo`. The document went from 1,900 KB to
1,048 KB in the process, because there are fewer elements and each one carries a list of
endpoints.

Validation aborts on the first defect, so these were found one at a time, with each repair
exposing the next.

## Two boundaries the patch does not reach {#out-of-reach-tokens}

Two boundaries belong to the same failure class as the upstream patch while staying out of its
reach. A `WITH` operand is absent from the licence list, so its case stays as written. Such an
unknown token also comes from the `+` suffix, which puts `LGPL-2.1+` out of scope.

In the image SBOM of `d39ec743a79d8f27`, 253 expressions carried 31 distinct tokens, and each
of those tokens was out of the patch's reach for one of those two reasons.

The reduced document of the reference build holds 48 expression elements with 29 distinct
tokens. This document holds no lower-case operator, and `+` and `WITH` do not occur in it
either. Because the kernel syscall note arrives as
`LicenseRef-GPL-2.0-with-Linux-syscall-note`, no IRI collision has occurred.

If two spellings of an out-of-scope token coincide in one image, however, the abort from a
duplicate IRI happens again.
