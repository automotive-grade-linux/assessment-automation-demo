# The design

This repository takes the CVE verdicts upstream produced and checks whether the grounds behind them hold up. Registration, triage, VEX, identity and the correction loop fit together the way they do because of two facts about the order the work runs in, namely that the build holding the information a verdict needs is deleted, and that the same build is assessed again and again.

*A Japanese version of this page is at [日本語](../../ja/design/)*

## Summary

Yocto's `sbom-cve-check` decides deterministically whether a CVE affects the product. This repository does not replace those verdicts, so no path exists by which it re-decides a CVE that upstream has settled.

What this repository takes on is the work below, which follows the arrival of an upstream verdict.

- reads the inputs upstream used as grounds for a verdict, and checks whether those inputs support it
- sends what they turn out not to support to `under_investigation`, rather than leaving it at `not_affected`
- reads and keeps the build information upstream could not use, such as which sources were actually compiled, because upstream's deterministic analysis runs once that information exists
- logs what was read, the verdict and the approval, so that the same verdict can be re-derived later

## Motivation

What fixes the design is a pair of facts about the order in which a Yocto build and the vulnerability work proceed. Both of them come out of that order itself, so no choice of tool in the implementation removes either.

### Triage begins after the build is gone

Some information exists only in the build directory, such as which sources were actually compiled and which variables were in effect for a given recipe. Nothing can be asked about any of it once the build directory has been deleted, which limits the chance to read it to a single occasion while the build survives.

A CVE verdict has to be revisited after the product has shipped. By then the build directory has been deleted, so the work of reading the build information and the work of judging with it sit far apart in time. In other words, once the reading is finished while the build exists, the judging can run on that result alone.

The stages are cut to fit that one chance to read.

- **Extraction is separate from triage.** It is the stage that runs while the build still exists
- **Registration is the point where what was read is frozen.** A digest is attached there, and the contents do not change afterwards
- **The triage loop reads the registry only.** It never visits the build directory, which is gone by the time triage starts

### One build is assessed many times, and only the status moves

One build is assessed again each time an advisory appears, including after it has shipped. The component list is the same on the second assessment and on every one after it, whereas the advisory side grows, so what moves is the verdict on each CVE and nothing else. For example, when an advisory is added for a CVE that had been marked `not_affected`, the verdict for the same component moves to `affected`.

Because what stays and what changes are separate, the documents are split along the same boundary.

- **The VEX is a separate document from the SBOM.** The component list, which stays, and the verdict, which changes, never go into one document
- **A generation never edits the one before it.** The inputs change and the verdict is derived again

Registration is what answers the first fact, whereas the second fact happens later than registration, so the design divides into a part before registration and a part after it.

## Scope

This design covers Yocto builds only, because it is built on the assumption that it reads the artefacts `sbom-cve-check` and `create-spdx-3.0` emit. An SBOM that another build system emitted is therefore not an input. For example, an SBOM made from Buildroot or Debian packages cannot be taken in.

Seen from the wider SBOM operations automation pipeline, this is the A2 normalisation activity. The name of the activity is borrowed from that pipeline's design documents, because calling one activity by a second name leads a reader to take it for a different activity. Where the two descriptions disagree, the pipeline's design documents are the canonical ones.

## Out of scope

The items below sit outside this design. Some of them belong to the wider platform, which is why this repository does not implement them.

- licence determination
- policy evaluation with OPA
- ticket issuing
- dashboards
- one artefact that combines SBOM and VEX
- conversion to CSAF
- continuous monitoring

An artefact that combines SBOM and VEX contradicts the sixth of the [invariants](#invariants), so it is not added. If upstream's statements and this repository's statements merge into one document, a reader can no longer tell which author made which claim.

A second reduced SBOM is also left unbuilt. Holding two documents that describe the same image creates the work of keeping both in agreement, and that work falls behind over time until the two drift apart. Using the normalised SBOM as the triage input and as the document handed to a recipient means the work of reconciling them never arises.

## Design

### The invariants that define the design {#invariants}

The rules below define the design, so breaking any one of them leaves the design unsound.

1. **`tools/` is deterministic.** It makes no model calls, reaches no network and reads no clock that affects its output, so the same inputs give byte-identical output. Inference lives in `skills/`, which makes the directory boundary the judgement boundary as it stands.
2. **The agent never decides a status.** Skills produce candidates and evidence, `tools/` turns those into a proposal, and a human turns the proposal into a decision. No path exists where a model's output alone moves a status, and a person's own evidence enters the same path as an input.
3. **Evidence requirements are asymmetric.** A move toward `affected` or `under_investigation` is unconditional, whereas a move toward `not_affected` requires a justification named from the standard vocabulary, the evidence set `policy/evidence-requirements.yaml` lists, and human approval.
4. **Absence of evidence is not evidence of absence.** When completeness cannot be established, the record moves to `under_investigation` instead of moving to `not_affected`.
5. **A Skill reads the evidence bundle and nothing else.** Source content comes through `tools/aaa/broker.py` one file at a time against a named digest, and every request is appended to the access log. The build tree and `DL_DIR` are never handed to a Skill.
6. **The primary VEX is never rewritten.** This repository's statements live in a separate overlay document that references the SBOM by digest. Upstream's statements and this repository's statements are never mixed into one artefact.
7. **A correction enters as an input.** A reviewer names the artefact that produced the wrong verdict instead of editing the verdict. When that artefact is updated its hash changes, which advances the generation.

These conditions are pinned by tests, so when one of them breaks, the failing test says which one it was. [Implementation status](../status.md#tests-pin-the-invariants) describes that correspondence.

### Registration freezes the facts {#registration}

Registration is the point that freezes the facts only the build directory reveals. Extraction is the one stage that requires a build directory, so every stage after registration reads nothing but the artefacts that entered the registry.

Everything the build directory knows and the artefacts do not gets the same treatment, namely the resolved `AUTOREV` revisions of the vulnerability databases, the expanded `PACKAGECONFIG`, the effective `SPDX_INCLUDE_COMPILED_SOURCES` per recipe, and the layer revisions and dirty state.

A variable that could not be captured is logged as `null` rather than as an empty value. An empty value reads as "this recipe enabled nothing", whereas `null` reads as "nobody captured this", so giving both the same representation leaves a later analysis unable to tell them apart. That difference decides whether a `vulnerableCodeNotInExecutePath` holds.

The two digests differ in the role each one plays. `build_id` is computed from the extraction body alone and identifies the build itself, whereas `registration_digest` pins the set of artefacts a later assessment reads.

`tools/yocto/extract.py` names the body's keys in `BODY_KEYS`, so a change to those keys appears in the diff. A re-identification therefore never happens quietly.

The same content registered from a different machine has to yield the same identifier. Machine-dependent paths therefore go into the `locations` block, which the digest does not cover. [Splitting at registration](../pipeline/split.md#locations) gives the detail.

Re-registering identical content does nothing, whereas an attempt to register different content under the same `build_id` fails. The only way to deliver a later derivation to a registered build is therefore to register it once more.

A build is registered only after its normalised SBOM exists, because registering ahead of the normalised SBOM would announce an assessment nobody can run.

### What registration hands over {#what-registration-hands-over}

A registration entry names the artefacts below. Whether an artefact travels differs from one artefact to the next, whereas the registration digest covers a wider set than this table shows: `DIGESTED_ARTEFACTS` in `tools/aaa/register.py` is the canonical list, and it also covers the extraction result, the SPDX validation, the enabled variables, the licence evidence and the installed files.

| Artefact | Format | Travels | Why it exists |
|---|---|---|---|
| assessment SBOM | SPDX 3.0.1 | digest only | It is the complete graph, and it is gigabyte-scale |
| compiled-sources index | ours | travels | It is the only thing the exclusion analysis asks of `COMPILED_SOURCES`. It maps a component to its set of compiled paths, with a flag for whether the setting was in effect |
| normalised SBOM | SPDX 3.0.1 | travels | It is the reduced subset. It is the distributable, and at the same time the triage input |
| normalised index | ours | does not travel | It is the component-scope view, the derived fields and the coverage report |
| evidence bundle | ours | does not travel | It is upstream's file manifests and the expanded recipe variables |
| patched CVEs | ours | travels | These are the CVEs this build patches. `tools/yocto/patch_cves.py` reads them from the patches at extraction time |
| overlay VEX | OpenVEX | travels after approval | It is this repository's statements, one document per generation |
| severity snapshot | ours | does not travel | It is the CVSS, EPSS and KEV pinned for ranking |

Which program reads and writes each artefact is set out in [Data flow](../reference/dataflow.md).

### How the layers divide, and which can be terminal {#layers}

The work divides into five layers according to who judges, and of those only L0, L1 and L4 can be terminal.

| Layer | Who | Terminal | Work |
|---|---|---|---|
| L0 | upstream, deterministic | terminal | Uses the `sbom-cve-check` verdict as it stands |
| L1 | this repository, deterministic | terminal | Classification, reason-class tests, the gate, integration |
| L2 | small model | not terminal | One job only: it reads advisory prose where there is no structured field. L1 re-tests every output |
| L3 | large model | not terminal | Evidence assembly, identity, reconciliation |
| L4 | a human | terminal | Approval, correction, product knowledge |

The test for giving work to a small model is whether a script can check afterwards that the answer was right. The difficulty of the task and the size of the model play no part in this division.

L2 is thin on purpose. Almost everything that looked like work for a small model turned out, once examined, to be writable as deterministic work. The one job that remains is to read advisory prose where there is no structured field.

Routing is deterministic. If a model decided its own promotion, the question of which record reached a human and why would have no answer. Because L2 and L3 are never terminal, the second of the [invariants](#invariants) holds as implemented code.

### The flag that decides product scope {#product-scope}

A CVE on `qemu-native` attaches to a program that ran on the build machine, and it is not counted among the vulnerabilities the shipped image carries. The information that distinction needs is already in the SBOM, because Yocto's recipe extension carries `is-native`. This mark is read onto each component by `tools/sbom/normalize.py`, after which `tools/yocto/partition.py` stamps `product_scope` onto every record.

The read is placed before the repair because the licence repair drops the recipe extension that spdx/tools-java cannot read. In the opposite order, `is-native` survives in no artefact at all.

`tools/aaa/route.py` keeps a native record out of every layer above L1 and records only the reason for the exclusion onto the record. Since no proposal is made for an excluded record, its statement enters neither the overlay nor the OpenVEX document.

An excluded component stays in the artefacts. It stays in the normalised SBOM and in the compiled-sources index, so exclusion does not mean deletion. A CVE on a build tool is also something that somebody should handle, so the description itself is kept.

The judgement uses the flag in the SBOM rather than the name of the component. A decision by the `-native` suffix would miss a name like `libtool-cross`, whereas it would wrongly catch a name like `perl-cross-1.6.4.tar.gz`.

Auditing the build host is a real job. Nobody has asked this repository for it, however, and when the request does arrive, this flag switches the range without a change to the code.

The scope lives in `policy/triage-policy.yaml`. Returning every component to triage means editing that policy, whereas changing the range for one run only means passing `--triage-scope all`. Either way, the scope applied is recorded into `metrics.json`. The count excluded and the result of the widened run are canonical in [Product scope](../findings/scope.md).

### Per-file licence grounds {#licence-evidence}

Determining a licence is a different act from validating one. The grounds for a determination exist per file, whereas validation is satisfied per package. Yocto emits a concluded licence nowhere, so the determination itself stays outside this repository.

Normalisation keeps the whole licence side per package and drops only the per-file relationships. It keeps the whole side because a consumer other than triage reads the same document. For example, a licence policy check reads the declared licence, the expression it points at, and the text that defines a `LicenseRef-`.

The licence texts are kept as well, because a test would not catch one going missing. The subset of the normalised SBOM is tested for dangling references. A `LicenseRef-` definition, however, appears as a dictionary value, so a reference check that walks properties passes a missing definition through undetected.

`tools/yocto/license_evidence.py` records the grounds into `license-evidence.json`, beside the distributed document rather than inside it. Per recipe this file keeps the licence expressions of the source files with counts and examples, and per component it keeps whether a declaration and a choice exist. It falls under `registration_digest`, whereas triage never reads it once.

The figures come from the reference build. Of the 435 shipped components, 435 carry a declared licence, and none is missing one. Components carrying an expression with a choice, that is, an expression the recipient can choose from, number 44 of all 771 components. For example, `AFL-2.1 OR GPL-2.0-or-later` is an expression of that shape, and which branch to take is decided by the per-file grounds.

On the same reference build, the aggregated per-file licence expressions number 807,566, and the `license-evidence.json` that holds them is 0.54 MiB. Putting the same facts back inside the distributed document would undo the point of the reduction.

The distribution SBOM of the wider pipeline is yet another artefact. It carries each component's concluded licence inline. Because that artefact is regenerated from the normalised SBOM and from the package facts that licence determination produces, the activity that regenerates it does not exist in this repository.

The number of relationships dropped is canonical in [Two artefacts](../sbom/index.md#relationships).

### CVEs that a patch names are read at extraction time {#patch-cves}

Among the CVEs that the layer patches name, some appear nowhere in the primary assessment. Upstream reports `fix-file-included` only for a CVE that the vulnerability databases knew at build time.

The patch record is readable only while the layers are checked out, which is why `tools/yocto/patch_cves.py` reads the patches at extraction time. The rules it uses are the patch file name and the `CVE:` line inside the patch, both of which upstream itself defined.

The result travels with the registration, so a later generation gets an answer without the layer repositories. The counts and the effect of each rule are canonical in [Recall after shipping](../findings/recall.md#patch-named-cves).

## Alternatives

The table below lists the alternatives considered and refused, together with the cost the chosen decision carries.

| Decision | Alternative refused | Reason |
|---|---|---|
| A labelled union | The intersection of primary and secondary | The intersection removes the part that the primary marked Unpatched and the secondary did not find. No other path catches that part at all |
| The gate as booleans | A threshold on a composite score | A score is arguable; a missing precondition is not |
| Deterministic routing | A model decides its own promotion | Otherwise there is no answer to "why did this record reach a human?" |
| Self-reported confidence at weight 0 | Use confidence in the gate | It cannot be falsified, it is not calibrated, and a model update changes what it means |
| A fixed cause vocabulary | Free-text explanations | Prose cannot be counted, and counting is what routes a correction |
| Normalisation keeps the CISA elements | A minimal triage-only document | One artefact serves both distribution and triage, so two documents cannot disagree |
| SPDX 2.3 is generated | Converted from 3.0.1 | Otherwise a converter's defects become ours |
| An overlay VEX | Editing the primary VEX | Provenance stays readable. The asymmetry becomes structural rather than a policy setting |

The counts behind each label are canonical in [One generation end to end](../findings/generation.md#labels).

## Undecided

[Implementation status](../status.md) holds the undecided design decisions and the known gaps. What remains undecided is how to add a key to the extraction body after the freeze, and how far to trust upstream in verify, both of which are described in [Undecided design decisions](../status.md#undecided). The known gaps themselves are canonical in [Known gaps](../status.md#known-gaps).
