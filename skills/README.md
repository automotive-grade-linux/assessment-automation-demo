# Skills

Two families, and the split is the judgement boundary made concrete.

**`procedural/`**: handling one frozen input. Each of these owns one thing the
run froze: what it contains, what its absence means, and what it cannot answer.
They fetch facts by a fixed procedure and never propose a status.

This family is thin on purpose. L2 exists to dispose of the obvious cheaply, and
the mechanical jobs live in `tools/`: deriving affected files from a CVE record or a
fix commit, reading a CVSS vector, grouping backported fixes
instead. A layer is worth what it removes from the layer above, so the limit case
of "keep the obvious cheap" is that the obvious becomes free. One job remains:
reading prose where no structured field exists.

**`reasoning/`**: judgement across inputs. These propose candidates,
justifications and explanations, always with citations, and never write a status.

Neither family decides routing. `tools/aaa/route.py` does that, deterministically,
because a model that chooses its own escalation makes the boundary unauditable:
there stops being an answer to "why did this reach a human".

## One Skill per frozen input

The freeze manifest names the inputs. Each gets a Skill, so there is one place
that knows how to read it and one place that knows what its absence means.
Absence means something different in each input, and mixing them up is easy: an
unlisted EPSS is unknown, an unlisted KEV entry is an assertion, and a missing
compiled-sources marker is a failure rather than an open question.

These run on the small model, because reading one input is what a small model is
for. They are **helpers, not escalation steps**: any layer may call one, and
calling one does not move a record up the ladder. Only `route.py` moves records,
and only `advisory-prose-extraction` is a task it routes to.

| frozen input | Skill | is a routed task |
|---|---|---|
| advisory databases | `cve-record-lookup` | no, a helper |
| compiled-sources index | `compiled-index-query` | no, a helper |
| normalised SBOM index | `normalized-sbom-query` | no, a helper |
| evidence bundle | `evidence-bundle-query` | no, a helper |
| secondary scanner output | `scanner-output-reader` | no, a helper |
| severity snapshot | `severity-lookup` | no, a helper |
| previous overlay, decision corpus | `prior-generation-lookup` | no, a helper |
| **advisory prose, last resort** | **`advisory-prose-extraction`** | **yes — the one L2 task** |

## Judgement

These run on the large model and are the tasks `route.py` escalates to.

| Skill | routed task | what it produces |
|---|---|---|
| `integrated-assessment` | `assess_integrated` | a coherent proposal, or the incoherence, per record and per package |
| `identity-resolution` | `disambiguate_identity` | identifier candidates with evidence |
| `justification-proposal` | `propose_justification` | a justification and its evidence, for claims no script settles |
| `tool-output-reconciliation` | `reconcile_conflict` | why two tools disagree, from a fixed cause vocabulary |

L2 and L3 are never terminal. Every output re-enters a deterministic check.

## Rules that hold across all of them

**Cite, do not characterise.** Every claim names a field and a value that
`tools/` can re-read. A claim that cannot be checked has no weight, however well
argued.

**Absence is a result.** "The record does not say" is a useful answer. Guessing
to make the pipeline produce something is the failure this whole design exists to
prevent.

**Never write a status.** Propose; a human or a deterministic check decides.

**Read the snapshot, not the network.** Every input is pinned in the run
manifest. A verdict that cannot be re-derived from the manifest is worthless for
the purpose this project serves.
