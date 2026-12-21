# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Compose what a reviewer reads for one generation.

A pull request body is where this design either works or does not. The reviewer is
being asked for exactly one kind of decision - approval of statements that lower a
status - and everything else is context. So the order is what to decide, how far
each finding can be trusted, what was settled without judgement, what a Skill
proposed, and only then the raw movement.

Two rules shape it, both learned by getting them wrong.

**Every count carries the route that produced it.** A finding reached through a CPE
with a real vendor is a statement about this build; one reached by claiming the
component is another distro's package is a question about it, and on the reference
image the second kind outnumbered the first (docs/content/en/findings/identifiers.md#three-tiers). Presenting them as
one number is how a reviewer approves the wrong thing.

**Absence is reported as absence.** "No statement needs approval" and "no statement
moved" are results worth stating plainly, not empty sections to leave out - an empty
section reads as an oversight, and a reviewer who cannot see that nothing is being
asked of them starts looking for what they missed.

This lives in tools/ because it is a pure function of a run directory, and it moved
out of scripts/open-pr.sh because composing 200 lines of markdown inside a heredoc
inside a shell script is untestable by construction.

Usage:
    python -m tools.aaa.pr_body --run runs/<id> --generation 2 --out runs/<id>/pr-body.md
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib

TRUST = {
    "identity": "a CPE with a real vendor, or a purl asserted deliberately. "
    "About this build",
    "weak": "the name matched and nothing else did. Collisions live here "
    "(`*:sqlite3` reaches the Node.js package of that name)",
    "lookup": "the component was claimed to be another distro's package, so the "
    "answer carries that distro's patch state. Raises a question, settles nothing",
}


OUR_CHECK = (
    "our reading of the specification. Complete, and nothing corroborates it"
)

# Measured, not inferred: go-vex accepts a not_affected with no justification, an
# affected with no action statement, an invented status word and a document with no
# author. It rejects a wrong @context. So "vexctl: ok" means the document loads,
# and a reviewer who read it as "this is valid OpenVEX" would be approving on a
# claim nobody made.
REFERENCE_CHECK = (
    "the reference implementation could **load** the document. go-vex checks the "
    "context and the JSON shape and little else, so this is not a conformance "
    "verdict"
)

CONSUMER_CHECK = "a real consumer accepted it, and acted on the statements below"


def _openvex(run: pathlib.Path) -> list[str]:
    """The document being approved, and what each check does and does not say."""
    document = _json(run / "openvex.json")
    if not document:
        return []
    check = _json(run / "openvex-check.json", {}) or {}
    consumer = _json(run / "openvex-consumer.json", {}) or {}
    reference = check.get("reference") or {}
    observed = consumer.get("observed") or {}
    predicted = consumer.get("predicted") or {}
    statuses: collections.Counter = collections.Counter(
        s.get("status") for s in document.get("statements") or []
    )

    out = [
        "### 0. The OpenVEX document this pull request asks you to approve",
        "",
        f"`{run.name}/openvex.json` — `{document.get('@id')}`, version "
        f"{document.get('version')}, "
        + ", ".join(f"{count} `{status}`" for status, count in sorted(statuses.items()))
        + ". Every statement in it is one this generation's overlay already carried; "
        "the primary VEX is unmodified.",
        "",
        "Three checks, and they make three different claims. A check that was not "
        "asked is not a check that said yes:",
        "",
        "| check | verdict | what it establishes |",
        "|---|---|---|",
        f"| ours (`tools/sbom/openvex.py`) | "
        f"{'conformant' if (check.get('structural') or {}).get('conformant') else 'NOT conformant'}"
        f" | {OUR_CHECK} |",
    ]
    if reference.get("requested"):
        verdict = "loaded" if reference.get("accepted") else "REFUSED"
        out.append(
            f"| `openvex/vexctl` {reference.get('version') or ''} | {verdict}"
            f" ({reference.get('statements_read')} statements read) "
            f"| {REFERENCE_CHECK} |"
        )
    else:
        out.append(f"| `openvex/vexctl` | not asked | {REFERENCE_CHECK} |")
    if observed.get("requested"):
        verdict = "accepted" if observed.get("accepted") else "REFUSED"
        out.append(
            f"| `grype` {observed.get('version') or ''} | {verdict}"
            f" ({observed.get('filtered')} of {observed.get('matches')} findings "
            f"filtered) | {CONSUMER_CHECK} |"
        )
    else:
        out.append(
            "| `grype` | not asked (no `AAA_GRYPE`) | "
            f"{CONSUMER_CHECK}. Not asking is not the same as being told yes |"
        )
    out.append("")

    if predicted:
        out.append(
            f"**{predicted.get('matches_a_consumer_could_filter')} of "
            f"{predicted.get('scan_matches')} findings in this run's pinned scan "
            "could be filtered by this document.**"
        )
        if predicted.get("why_zero"):
            out += ["", f"Zero, and not because the document is wrong: {predicted['why_zero']}."]
        out.append("")
    return out


def _jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _json(path: pathlib.Path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def compose(run: pathlib.Path, generation: str) -> str:
    metrics = _json(run / "metrics.json", {}) or {}
    overlay = _json(run / "overlay.json", {}) or {}
    delta = sorted((run / "delta").glob("*.json")) if (run / "delta").is_dir() else []
    records = _jsonl(run / "proposed.jsonl") or _jsonl(run / "scored.jsonl")
    manifest = _json(run / "manifest.json", {}) or {}
    inputs = manifest.get("inputs") or {}
    inference = inputs.get("inference") or {}
    lookup_input = inputs.get("secondary_scanner_lookup_output") or {}

    out: list[str] = [
        f"## Assessment generation {generation}",
        "",
        f"- run `{metrics.get('run_id')}`",
        f"- manifest `{metrics.get('manifest_digest')}`",
        f"- overlay `{overlay.get('content_digest')}`",
    ]
    if inference:
        out.append(
            f"- inference `{inference.get('model')}` "
            f"({inference.get('guarantee', 'replayable_not_rederivable')}); "
            "every output re-checked deterministically"
        )
    if lookup_input:
        out.append(
            f"- exploratory scan claimed `{lookup_input.get('distro_claimed')}` for "
            "components with an approved lookup mapping"
        )
    out += [
        "",
        f"**{len(delta)} statements changed.** The primary VEX is unmodified and "
        "remains authoritative for anything not restated here.",
        "",
    ]
    out += _openvex(run)

    # ------------------------------------------------------------ 1. the decision
    awaiting = [
        r
        for r in records
        if (r.get("proposal") or {}).get("status") == "not_affected"
        and not (r.get("decision") or {}).get("approved")
    ]
    out += ["### 1. Decisions this pull request asks for", ""]
    if awaiting:
        out += [
            f"{len(awaiting)} statements move toward `not_affected` and need "
            "approval. Nothing else here does: raising the stated risk is automatic.",
            "",
            "| CVE | component | justification | evidence | proposed by |",
            "|---|---|---|---|---|",
        ]
        for record in awaiting[:40]:
            proposal = record["proposal"]
            score = record.get("evidence_score") or proposal.get("evidence_score") or {}
            out.append(
                f"| `{record['cve']}` | `{record['component']['name']}` | "
                f"{proposal.get('justification', '—')} | "
                f"{score.get('confirmed', '?')}/{score.get('required', '?')} | "
                f"{proposal.get('proposed_by', '—')} |"
            )
        if len(awaiting) > 40:
            out.append(f"| … {len(awaiting) - 40} more | | | | |")
    else:
        out.append(
            "**None.** No proposal assembled the full evidence set a `not_affected` "
            "requires, so nothing here asks to lower a status. Everything below "
            "either raises the stated risk or stays open, and neither needs approval."
        )
    out.append("")

    rejected = _json(run / "rejected.json")
    if rejected:
        out += [
            f"#### {len(rejected)} proposed `not_affected` statements were dropped",
            "",
            "A `not_affected` needs a justification named from the vocabulary and a "
            "complete evidence set. These fell short and were not written:",
            "",
        ]
        for entry in rejected[:20]:
            score = entry.get("evidence_score") or {}
            out.append(
                f"- `{entry['cve']}` / `{entry['component']}` — "
                f"{score.get('confirmed')}/{score.get('required')} evidence"
            )
        out.append("")

    # -------------------------------------------------------------- 2. how far
    tiers: collections.Counter = collections.Counter()
    labels: collections.Counter = collections.Counter()
    patched: list[dict] = []
    for record in records:
        cross = record.get("crosscheck") or {}
        if cross.get("label"):
            labels[cross["label"]] += 1
        if cross.get("evidence_confidence"):
            tiers[cross["evidence_confidence"]] += 1
        if cross.get("build_patch"):
            patched.append(record)

    if tiers:
        out += [
            "### 2. How far the crosscheck can be trusted",
            "",
            "| route | findings | what may be concluded |",
            "|---|---:|---|",
        ]
        for tier in ("identity", "weak", "lookup"):
            if tiers.get(tier):
                out.append(f"| {tier} | {tiers[tier]} | {TRUST[tier]} |")
        out.append("")
        if tiers.get("lookup"):
            out += [
                f"The {tiers['lookup']} `lookup` findings are capped at "
                "`under_investigation` by `tools/aaa/gate.py` whatever else is true of "
                "them, and a zero from that route means the name is unknown to that "
                "tracker rather than that the component is clean.",
                "",
            ]

    queue = _json(run / "identity-queue.json", {}) or {}
    if queue:
        skipped = queue.get("skipped") or {}
        out += [
            "#### Name matching",
            "",
            f"- **{len(queue.get('queue') or [])}** shipped components have never been "
            "answered. Each is one model call, ever: a mapping is a judgement about "
            "identity, the version comes from the build, and an answer of \"nothing "
            "found\" is recorded too so the question is not re-asked",
            f"- reused without inference this run: "
            f"{skipped.get('mapped_in_registry', 0)} mapped, "
            f"{skipped.get('asked_and_unresolved', 0)} previously unresolved, "
            f"{skipped.get('already_identified', 0)} already identified by the build",
            "",
        ]

    # ---------------------------------------------- 3. settled without judgement
    settled: list[str] = []
    if labels.get("suppressed_by_primary_vex"):
        settled.append(
            f"- **{labels['suppressed_by_primary_vex']}** suppressed by the primary "
            "VEX: upstream already stated Patched or Ignored and the gate accepted it"
        )
    if patched:
        files = sorted({f for r in patched for f in r["crosscheck"]["build_patch"]})
        settled.append(
            f"- **{len(patched)}** are already patched in this build "
            f"({len(files)} patch files name the CVE). The evidence is a filename "
            "rather than an inference; whether the fix is complete is still a "
            "judgement, so these sit at `under_investigation`"
        )
    interpretation = _json(run / "scan-interpretation.json", {}) or {}
    for cause, count in (interpretation.get("mechanically_settled") or {}).items():
        settled.append(
            f"- **{count}** settled as `{cause}` from the scanner's own account of "
            "how it matched, before any model ran"
        )
    if labels.get("corroborated_against_a_refused_verdict"):
        settled.append(
            f"- **{labels['corroborated_against_a_refused_verdict']}** kept "
            "deliberately: upstream says not affected, the gate refused that verdict, "
            "and the scanner reports it anyway. Suppressing here would discard the "
            "only independent evidence there is"
        )
    if settled:
        out += ["### 3. What was settled without judgement", ""] + settled + [""]

    # -------------------------------------------------------- 4. the Skill's pass
    skill_outputs = sorted(run.glob("skill-output.*.json"))
    if skill_outputs:
        out += ["### 4. First pass by a Skill", ""]
        for path in skill_outputs:
            name = path.name[len("skill-output.") : -len(".json")]
            payload = _json(path, {}) or {}
            # Answers, not proposals: a Skill answers every subject it is given, and an
            # empty list is the answer "the prose names no path". Counting those as
            # proposals told a reviewer the model had supplied files for 81 CVEs when it
            # had supplied them for 16, and printed the rest as `CVE-1999-0524 → ` with
            # nothing after the arrow.
            affected = {
                cve: paths
                for cve, paths in (payload.get("affected_files") or {}).items()
                if paths
            }
            answered = payload.get("_answered") or len(payload.get("affected_files") or {})
            weak = sum(
                1
                for cve in affected
                if (payload.get("strength") or {}).get(cve, "weak") == "weak"
            )
            out.append(
                f"- `{name}` was asked about {answered} CVEs and proposed affected "
                f"files for **{len(affected)}** of them "
                f"({weak} declared weak evidence), model "
                f"`{payload.get('model') or inference.get('model') or 'unknown'}`"
            )
            for cve in sorted(affected)[:8]:
                quoted = (payload.get("quoted") or {}).get(cve)
                shown = ", ".join(sorted(affected[cve])[:3])
                out.append(
                    f"  - `{cve}` → {shown}"
                    + (f' — quoted: "{quoted[:120]}"' if quoted else "")
                )
        source = metrics.get("affected_files_source") or {}
        if source:
            out += [
                "",
                "Affected-file provenance across the run: "
                + ", ".join(f"`{k}` {v}" for k, v in sorted(source.items()))
                + ". The deterministic route wins every collision, so a Skill never "
                "overwrites a derivation that needed no inference.",
            ]
        out.append("")

    # ------------------------------------------------------------ 5. gate refusals
    gate = metrics.get("gate_failures_by_component") or {}
    if gate:
        out += [
            "### 5. Upstream `not_affected` verdicts that did not survive the gate",
            "",
            "Each rests on a source list that cannot be shown to be a "
            "compiled-sources list, so it moved to `under_investigation`. This is not "
            "a claim that the component is vulnerable.",
            "",
        ]
        out += [f"- `{name}` — {count}" for name, count in gate.items()]
        out.append("")

    # --------------------------------------------------- 5b. verdicts taken on trust
    # A pass, not merely an un-redone comparison: a `fail` also carries
    # comparison_redone false when a required condition is what failed, and listing
    # a refused verdict under "accepted" says the opposite of what happened.
    accepted_on_trust = [
        r for r in records
        if (r.get("gate") or {}).get("result") == "pass"
        and (r.get("gate") or {}).get("comparison_redone") is False
    ]
    if accepted_on_trust:
        components_on_trust = {}
        for record in accepted_on_trust:
            name = record.get("component", {}).get("name", "unknown")
            components_on_trust[name] = components_on_trust.get(name, 0) + 1

        out += [
            "#### Verdicts accepted without re-comparison",
            "",
            f"**{len(accepted_on_trust)} records** across "
            f"{len(components_on_trust)} component"
            f"{'s' if len(components_on_trust) != 1 else ''} were accepted on the basis that upstream's required "
            "conditions held, but the comparison against affected files was not "
            "re-done. Upstream's own comparison was taken on trust.",
            "",
        ]
        top_components = sorted(
            components_on_trust.items(), key=lambda x: -x[1]
        )[:10]
        for name, count in top_components:
            reason = next(
                (r.get("gate", {}).get("not_redone_because", "")
                 for r in accepted_on_trust
                 if r.get("component", {}).get("name") == name),
                ""
            )
            out.append(f"- `{name}` — {count} records" +
                      (f" ({reason})" if reason else ""))
        if len(components_on_trust) > 10:
            out.append(f"- … {len(components_on_trust) - 10} more components")
        out.append("")

    # -------------------------------------------------------------- 6. the movement
    by_change: dict[str, list[str]] = {}
    for path in delta:
        item = _json(path, {}) or {}
        statement = item.get("statement") or {}
        by_change.setdefault(item.get("change", "changed"), []).append(
            f"- `{(statement.get('vulnerability') or {}).get('name')}` — "
            f"{statement.get('status')}"
            + (
                f" ({statement['justification']})"
                if statement.get("justification")
                else ""
            )
        )
    out += ["### 6. Statements that moved since the previous generation", ""]
    if by_change:
        for change in ("changed", "added", "withdrawn"):
            if change in by_change:
                out += [f"**{change}** ({len(by_change[change])})", ""]
                out += by_change[change][:40]
                if len(by_change[change]) > 40:
                    out.append(
                        f"- … {len(by_change[change]) - 40} more in `delta/`"
                    )
                out.append("")
    else:
        out += [
            "None. Every statement is byte-identical to the previous generation, "
            "which is itself a result: the inputs that changed did not change a "
            "verdict.",
            "",
        ]

    out += [
        "---",
        "",
        "To correct something, comment `improve: <target>: <detail>`. The comment "
        "names what produced the wrong verdict; the artefact is updated and a new "
        "generation follows. Corrections are inputs, never edits, so do not edit "
        "files under `runs/`.",
    ]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--generation", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    body = compose(pathlib.Path(args.run), args.generation)
    pathlib.Path(args.out).write_text(body)
    print(f"body composed at {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
