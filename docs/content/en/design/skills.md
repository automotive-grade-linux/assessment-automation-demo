# The judgement boundary

The judgement boundary is a directory boundary, where `tools/` is deterministic and inference is placed in `skills/`. Because of that boundary, no path exists in which a model's output alone moves a status.

*A Japanese version of this page is at [日本語](../../ja/design/skills/)*

## Summary

What a model may read and what it may not is divided by directory. No file under `tools/` calls a model, reaches the network, or reads a clock in a way that affects its output, so the same inputs give byte-identical output.

Inference is placed in `skills/`, where a procedural Skill fetches the facts and a reasoning Skill builds a proposal from them. Neither of the two Skills decides a status.

## Motivation

Agents exist because no tool existed for the work of interpreting and reconciling tool output. That work is the safest part to delegate, because its output is a claim about documents. Work that produces a claim about the world is not included here.

Being a claim about documents fixes the shape that verification takes. For example, "this code is not vulnerable" is a claim about the world and therefore cannot be reproduced, whereas "the prose of this advisory states three version ranges" is a claim about a document and can be confirmed by reading the same document again.

## Out of scope

A model does not decide a status, so a Skill produces candidates and evidence, `tools/` then turns that evidence into a proposal, and a human turns the proposal into a decision.

The build tree and `DL_DIR` are never handed to a Skill, and neither is a path outside the bundle. Widening the surface is a change to the run, which puts it beyond the requests the broker can grant.

## Design

### The surface a Skill may read {#bundle-only}

The only thing that has to be reproducible is the assessment, and the build itself has no need to be reproducible. What gets frozen is therefore limited to what a Skill may look at, which makes that surface far smaller than the build tree.

The surface can be tested by machine because the digests chain together. Specifically, `registration_digest` covers the bundle index, the index covers the manifest of each component, a manifest covers its own path list, and `sources[].sha256` covers the archive that serves a file.

Copying a file into the registry does not amount to attesting that file. What attestation requires is that a digest name the file.

Whether to keep a copy or a pointer to fetch from is a separate decision. A pointer is enough for a normal assessment, and because the URL and the digest both come from the registration, `scripts/fetch-sources.sh` fetches the archive again later and deletes any archive that does not match. A product release, by contrast, keeps the copy, because at release time the archive itself becomes the record.

The digest holds the authority in either form, so a rewritten upstream appears as a failed fetch and no path exists by which it passes in silence.

### The broker, the only way in {#broker}

The only way in to source content is `tools/aaa/broker.py`. Content is served one file at a time against a named digest, and the answer is either an artefact the build registered or nothing at all.

The broker tests each element of the chain before it serves, and it refuses on a mismatch. A tarball re-fetched into `DL_DIR` is not the one the build registered.

A refusal is a valid answer, so a Skill that asks for a file that was not published receives a refusal, and the surface that run can read turns out narrower than expected. Every request, including the refused ones, is appended to `evidence-access.jsonl`.

The list of subcommands is canonical in [Data flow (the loop)](../reference/dataflow-loop.md#broker).

### The asymmetry of the evidence requirements {#asymmetry}

A move toward `affected` or `under_investigation` is automatic and therefore asks for no evidence. It is a shape that asks for no approval in order to raise a stated risk.

A move toward `not_affected` asks for a justification named from the standard vocabulary, the evidence `policy/evidence-requirements.yaml` lists for that justification, and human approval. `tools/aaa/overlay.py` enforces this at write time and drops a statement that falls short, so the rule holds even where a reviewer has been inattentive.

### Evidence a person supplies {#human-statement}

Of the three evidence ids that `vulnerableCodeNotInExecutePath` asks for, two, that is, `entry_point_evidence` and `init_unit_evidence`, are not settled by any amount of searching. Showing that code is never reached would mean enumerating every path on which execution starts. The remaining one that a search does settle is `packageconfig_state`.

An absence cannot mark an evidence item as confirmed, so the direction of the requirement is inverted and the items concerned are marked `satisfied_by: human_statement` and `machine_may: contradict_only`. A positive finding therefore works only in the direction of contradicting the justification, and not in the direction of supporting it.

The machine takes the half it can carry out soundly, and the claim itself comes from a person.

Every other item is `brokered_read`, so confirmation asks for a citation of a call that can be re-run. An item is counted only when it resolves, and what remains is printed to the screen.

A citation is recorded as it was spelled, and `verify` in `tools/aaa/reconcile.py` reads every cited field again. `tools/aaa/justification_proposals.py` recounts the score from the evidence instead of taking the score the output states. A confirmation written as prose does not enter the count, because that re-run is not possible for it.

The refusal in which the asymmetry actually worked is in [One generation end to end](../findings/generation.md#what-the-model-returned).

### A person's findings as inputs {#human-findings}

A person's own evidence also enters the same path as an input, rather than being treated directly as a decision. `tools/aaa/record_finding.py` writes what the person established into `corpus/findings/`, `tools/aaa/human_findings.py` folds it into the evidence set, and the proposal is re-derived from that set.

Without this path, two of the justifications that `policy/evidence-requirements.yaml` marks `decidable_by: human` cannot complete. The state in which the vocabulary is three entries smaller than the policy states comes out of the same gap.

The manifest pins `corpus/findings/`, so the act of recording a finding makes the next generation without changing this one.

### The two scores, and the line between them and the preconditions {#two-scores}

Folding the scores into one means answering two questions at once. `applicability_score` says how well a claim about this build is supported, whereas `priority_score` says where the record lands in the human queue.

Hard preconditions are left unscored, and the gate holds them as a short list of booleans. The evidence side is held as the strength of a source, without being converted into a boolean.

A score never overrides a precondition, and what it decides is only the order in which records that already passed the gate are worked.

`applicability_score` is normalised by the full configured weight rather than by the signals that happen to be present. For example, dividing by the signals that are present alone makes a record with one strong signal come out at 1.0. That is, "barely examined" reads as full marks.

CVSS, EPSS and KEV act on the `priority_score` side alone. A record that applies asks for a verdict even at a low EPSS. Mixing exploitation likelihood into sufficiency loses findings starting with the least important ones, with no regard for whether the evidence is sufficient.

The vector of signals is stored as well as the total, so the weights in `policy/scoring.yaml` can be recalibrated without re-running inference.

A model's self-reported confidence is stored as one signal, at weight 0. It can earn weight at the point where calibration shows that it predicts the final human decision.

### The ranking signals that are frozen {#ranking-signals}

CVSS, EPSS and KEV only order the human queue, and they do not reach the gate. EPSS is republished daily and KEV changes without notice, so `tools/sbom/severity.py` builds a snapshot pinned per run, and `tools/aaa/freeze.py` records it with a guarantee per source.

An EPSS that is not in the list is not treated as zero. Its absence means the CVE was published after the model run, so the record is flagged `priority_incomplete`. Scoring it as zero would line the vulnerabilities published last up at the bottom of the queue.

A flagged record is reviewed in a band of its own, rather than merged into the same order as the other records.

KEV is the exception, in that not being in the list means there is no known exploitation.

## Alternatives

Using a model's self-reported confidence in the gate was refused, because it cannot be falsified, it is not calibrated, and a model update changes what it means. Storing it at weight 0 leaves the state in which calibration can be tried later.

Dividing the layers by model size was also refused. The test for giving work to a small model is whether a script can check afterwards that the answer was right, and the difficulty of the task does not decide it. The table of work per layer is canonical in [The design](index.md#layers).
