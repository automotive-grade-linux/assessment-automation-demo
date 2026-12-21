# Four generations of the correction loop

*A Japanese version of this page is at [日本語](../../ja/findings/corrections/)*

This page gives how a generation moves once a correction is entered as an input. Because what is under evaluation is the mechanism of the loop, the content of the verdicts on this build is not evaluated here.

## Build `d39ec743a79d8f27` as the basis {#basis}

The basis of this measurement is build `d39ec743a79d8f27`, a `core-image-full-cmdline` from before the repair of the compiled-sources defect. What inference on this basis used was a stub runner. Because the reference build holds the first generation alone, it cannot serve a measurement that demands four generations. [Bases and denominators](index.md#other-bases) holds the list of these bases.

The four generations that exist for a single build each carried a different trigger, and all of them ran to completion. `scripts/assess-local.sh` resolves the three things one generation needs, then starts `assess-run.sh`, which CI calls as well.

## The triggers of the four generations and the inputs that changed {#four-generations}

The trigger of each of the four generations, together with the input that changed from one generation to the next, comes out as follows.

| Generation | Trigger | Input that changed |
|---|---|---|
| 1 | `new_build` | — |
| 2 | `skill_update` | an approved identifier: `cpe:2.3:a:openbsd:openssh:10.3p1` for `openssh-ssh` |
| 3 | `policy_change` | `min_compiled_extension_ratio` from 0.10 to 0.60 |
| 4 | `new_advisory_data` | a second dated snapshot, and a re-scan |

The `src_uri_host` and `upstream_release_artifact_name` that serve as the evidence for the identifier in generation 2 both derive from the frozen bundle.

The loop takes as its base condition the relation whereby a correction is an input, so that changing it brings about another generation. As a consequence of that relation, the manifest digest differs across all four generations.

## An empty delta as an accurate result {#empty-delta}

Because the delta was empty in all four generations, no statement changed. An empty delta is therefore an accurate result rather than a comparison that failed. The reason none of these input changes affects a verdict on this build differs from one changed input to the next.

- A corrected identifier changes what the scanner is able to match. It does not change the content of what the primary assessment decided.
- Raising a gate threshold increases refusals only where something is passing. Nothing passes on this build. The gate on this basis gave `fail` 8, `incomplete` 955 and `not_applicable` 6, with not a single `pass`. [What the gate refused](gate.md#before-the-fix) holds the breakdown.
- The scan of the next snapshot detected 2,955 matches, duplicates included, against 2,936. All 19 of the added matches folded into a `(component, CVE)` pair that Grype had already reported from a different identifier. Because Grype reports the same pair once per matched identifier, folding on `aaa:component` removes the duplicates.

The reference build, for example, holds 957 `pass` records, so the same threshold change does affect the verdicts there. This contrast shows that the result of moving a threshold varies with the basis.

## The regression test that reported `clean` {#regression}

The regression test against the two approvals logged from the first generation reported `clean`, because both of them agreed on identical evidence.

Since an inverted verdict and its re-approval are exercised in the scenario tests alone, exercising them on real data is held as an unmeasured item by [what has not been measured yet](open.md#not-yet-measured).

The approval in generation 2 was created for a check and deleted afterwards, and because an approval is a human decision, `approved_by` has to express that fact.
