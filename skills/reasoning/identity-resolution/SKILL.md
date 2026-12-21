---
name: identity-resolution
description: Propose identifier candidates for a component that carries no usable identifier — pkg:yocto only, or a CPE with a wildcard vendor. Use when a component was never matched against any advisory database. Proposes candidates with evidence; never asserts a match.
---

# Resolve component identity

## The problem

`pkg:yocto` is a registered purl type with no advisory feed behind it, and a CPE
whose vendor field is `*` matches by luck. A large share of components in a
Yocto image carry nothing else, so they are never compared against any database
and appear in no report at all. Silence here is not safety.

## What to produce

Candidates, each with independent evidence. Not a decision.

```yaml
component: libxcrypt
candidates:
  - identifier: pkg:github/besser82/libxcrypt@v4.4.36
    evidence:
      - id: src_uri_host
        detail: SRC_URI points at github.com/besser82/libxcrypt
      - id: version_tag_shape
        detail: upstream tags are v4.4.36; PV is 4.4.36
      - id: license_match
        detail: recipe LICENSE LGPL-2.1-or-later matches upstream COPYING
  - identifier: cpe:2.3:a:besser82:libxcrypt:4.4.36:*:*:*:*:*:*:*
    evidence:
      - id: cpe_dictionary_entry
        detail: exact product/version pair present in the pinned CPE dictionary
```

Evidence ids come from the fixed set below, because the count of confirmed
evidence becomes the Evidence Score. Prose written ad hoc cannot be counted.

`src_uri_host`, `homepage_match`, `version_tag_shape`, `license_match`,
`cpe_dictionary_entry`, `upstream_release_artifact_name`, `maintainer_match`,
`distro_source_package_name`.

## Two kinds of candidate, and they are not interchangeable

Every candidate carries a `use`, because the two make different claims:

```yaml
  - identifier: cpe:2.3:a:openbsd:openssh:10.3p1:*:*:*:*:*:*:*
    use: identity          # this component IS that upstream product
  - identifier: pkg:deb/debian/pam@1.7.2
    use: lookup            # some distro ships the same source under that name
```

`identity` is what closes the gap in the section above: it makes the component
count as identified, and advisory data keyed to that product applies to it.

`lookup` is how a component nothing can otherwise match gets *candidates*. It buys
reach and costs precision, both measured: a distro claim surfaced 362 CVEs a
CPE-based scan did not, including four that postdate the build's own database - and
66 of 71 genuinely new candidates were cases where the distro attributes a CVE to
its source package while NVD keys it to the product the code lives in
(docs/content/en/findings/recall.md#post-ship-recall). So:

- a `lookup` mapping never makes a component look identified, and nothing derived
  from it may support a `not_affected`. It can raise a record to
  `under_investigation`, which needs no approval, and that is its whole job.
- the distro's fix versions are that distro's. Applicability is re-decided from the
  pinned CVE data, never adopted from the tracker.
- **zero findings through a `lookup` mapping means the name is unknown to that
  source, not that the component is clean.** Say the first; the second is a false
  negative wearing the same shape.

**Never write a version into a candidate.** The mapping is identity; the version
comes from the build every time, and for a `lookup` mapping it is rounded *down* to
its numeric core - a distro revision (`1.7.2-1+deb12u1`) or a suffix that sorts above
it (`10.3p1`, `2.43+git`) is dropped. Rounding up would invite the answer "that
distro already fixed it", which is a false negative we would have produced ourselves;
rounding down can only produce findings that may not apply, and that direction needs
no approval. Measured on curl under debian:12: `7.88.1` returns 53 CVEs and
`7.88.1-10+deb12u14` returns 28.

A distro name is a judgement, not a substitution: `libpam` is Debian's `pam`,
`zlib` is `zlib1g` as a binary and `zlib` as a source. That is why this is a Skill
output with evidence rather than a rewrite rule in a tool.

## Boundaries

- Multiple candidates are a legitimate and common answer. Emit them all.
- Zero candidates is a legitimate answer. Say so rather than proposing the
  closest-looking name.
- Never collapse candidates to one because a downstream tool wants one. That no
  major scanner consumes more than one candidate is a finding about those tools,
  not a constraint on this output.
- An accepted candidate belongs in `skills/data/identifier-registry/` by pull
  request, keyed by purl, carrying its `use`. It is a fact about a package, not a
  product, so it is written once and reused everywhere.
- Never propose a distro mapping as `identity`, however confident the name looks.
  The registry applies `identity` to the assessed index; a wrong one there is a
  claim about the product rather than a lead to follow.
