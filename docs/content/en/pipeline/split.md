# Splitting at registration

Because the split point is registration, the build repository ends at registration, whereas the SBOM repository starts from that registration. This repository holds the work of both sides as a proof of concept, though the dependencies that would make a split hard were removed at design time.

*A Japanese version of this page is at [日本語](../../ja/pipeline/split/)*

## Summary

The build repository runs build, extract, repair, normalise, validate and register, and then ends by writing `registration.json` and the artefacts that file lists.

The SBOM repository resolves a registration first, and then runs the advisory snapshot, assess, propose, the overlay, the report and the review loop.

Because the split is completed by configuration alone, it requires no change to the code. In other words, what gets rewritten when the work is divided into two repositories is the configuration values and nothing else.

## Motivation

In a product environment, the build and the assessment live in different repositories. A build machine in many cases has neither a network nor model credentials. The assessment loop holds both of those, while holding no build directory.

Every stage after registration runs without reading a build directory. What the assessment reads is the registered logs, `policy/`, `skills/` and the decision corpus, whereas extraction reads no more than `tools/`, the build and the registry paths. Because the things each one reads do not overlap, that shape becomes the split line as it stands.

## Out of scope

The items the deployment side settles cannot be settled in this repository. Specifically, they are where artefacts are stored, the source mirror, and the `tools/` in each of the two environments.

A gigabyte-scale SBOM is registered as a digest plus a pointer for retrieval. Without `--artefact-store`, the pointer is a path on the build machine. The registration then records `resolvable_from: the build machine only` into the log, so a reader has no need to guess reachability from the string of the path.

Two repositories using the three packages is a distribution decision. Either vendoring or a checkout against the build environment is chosen.

## Design

![Splitting into two repositories at registration](../diagrams/split.svg)

### What travels {#travels}

What travels is `registration.json` and the artefacts it lists. Those are the normalised index, the normalised SBOM, the compiled-sources index, the evidence bundle, the log of CVEs a patch names, and the lightweight cve-check output. All of them are named by a content address built from a digest.

Because the receiving side recomputes `registration_digest`, an alteration to the registry after registration is detected before its contents are trusted.

Which artefacts travel is canonical in [The design](../design/index.md#what-registration-hands-over).

### What does not travel {#does-not-travel}

The build directory, the layer checkouts, `DL_DIR` and the vulnerability database do not travel. Keeping them from travelling was a design decision taken at the point where the shape of the split was settled.

What only those hold is therefore captured before registration. For example, the resolved `AUTOREV` revisions, the expanded recipe variables and the CVEs a patch names are all recorded into the log before registration, because weeks later no environment that could answer for them is left.

The advisory snapshot derivation reads the CVE database that the build side pinned. Since the database does not travel, that work runs either on the side that holds the database or against a mirror.

`tools/aaa/broker.py` serves file content out of `DL_DIR` on request. The bundle manifest travels, whereas the content of a file itself does not. Where `DL_DIR` has not been published, a Skill receives a refusal. Because that refusal is treated as a valid answer too, the only effect is that the surface the run can read turns out narrower than expected.

### A digest is not made to depend on where it is stored {#locations}

If a digest were made to depend on the storage location, the same content registered from another machine would take a different identity. Paths that differ per machine therefore go into the `locations` block, which the digest does not cover.

Extraction and the evidence bundle both follow this rule, so the same build registered from a mirrored `DL_DIR` still yields a matching digest.

`registration_digest` is recomputed in two places inside this repository. Because the verifying side refuses the registration if only one of them is changed, the two are kept in agreement by calling the same function.

### The difference between the layer boundaries and the split line {#layers-vs-split}

The build environment uses `yocto/`, normalisation, the SPDX tests and registration, whereas the triage environment uses the rest. This division cuts across the layers, so it does not follow the boundaries of the three layers.

What the split line settles is which environment reads the build directory, whereas what the layers settle is the knowledge that is allowed. Since the two settle different things, neither can be derived from the other.

The division into layers itself is canonical in the table in [The design](../design/index.md#layers).
