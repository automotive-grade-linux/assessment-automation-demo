# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Record an approved OpenVEX document into the registry, one entry per generation.

The document a reviewer approved on a pull request is the artefact a consumer
reads, and until now it existed only under ``runs/``, which is not tracked. It
reached the reviewer through the pull request and then nothing kept it. This puts
it where an audit looks::

    registry/builds/<build-id>/vex/
      index.jsonl               one line per approved generation
      gen<N>/openvex.json       the approved document, byte for byte as reviewed
      gen<N>/approval.json      what attests it

**Its own digest chain, and not the registration's.** ``registration_digest``
covers eight named files and nothing else - ``DIGESTED_ARTEFACTS`` in
``tools/aaa/register.py`` says which, and ``scripts/fetch-pinned-inputs.sh``
copies by artefact name rather than by walking the entry, so a ``vex/``
subdirectory is invisible to both. Adding one to the covered set is not the fix
either, and the reason is what registration means: it is the freeze of a build,
taken before any triage ran. A generation's verdicts arrive weeks later and there
are N of them, so a digest that covered them would change every time one was
approved - and every assessment that cited the old value would become
unverifiable, which is the one thing a build id must never do. It would also make
the digest unrecomputable from the build alone.

So the approval carries its own chain: ``document.sha256`` covers the document's
bytes, ``content_digest`` covers the approval body including that hash, and
``index.jsonl`` records both per generation. The tie to the build is a citation
rather than a containment - ``cites.registration_digest`` names the registration
this generation was assessed against, and it is checked against the entry's
``registration.json`` before anything is written. A document inside a registry
entry that the entry's digest does not attest is the defect this repository has
already fixed twice; the answer here is a second chain, not a wider first one.

**Immutable per generation.** Identical content re-recorded is a no-op. Different
content under the same generation fails and names what differs. Invariant 7:
corrections are inputs, so a later derivation reaches the registry as generation
N+1 and never as an edit to generation N.

**The catalogue counts as much as the directory**, for the reason
``register.py._in_catalogue`` exists: checking only the directory let a conflicting
re-registration be laundered by deleting it, leaving one catalogue asserting two
things about one id.

**What is checked before a document is called approved**, each because the
alternative is a false record:

*conformance* - the run's ``openvex-check.json`` verdict, and
``tools/sbom/openvex.validate`` asked again. The registry must not carry a
non-conformant document as an approved one.

*that the check covers this document* - the check file records the sha256 it
checked, so a check file left behind by an earlier document cannot vouch for this
one.

*that the document is this overlay's*. The document is derived from the overlay,
and it is the *run's* ``normalized.index.json`` that re-derivation reads, not the
registry entry's. They are different documents on purpose: the run applies the
identifier registry to the registered index (``tools/aaa/registry.py``, the
``registry_application`` block), so the run's copy carries the identifiers the
document's products were resolved against and the registry's carries what the build
knew. Reading the attested copy would look stricter and would report every document
as not matching its own overlay.


and if the overlay has been re-run underneath, the pair is not what was reviewed.
Nothing in an OpenVEX document names the overlay it came from - it is a document
for a consumer, and adding a field would change the reviewed bytes - so the
matching is established by re-deriving: ``tools/aaa/overlay_vex.build`` is
deterministic and pure, so running it over the run's ``overlay.json`` and
``normalized.index.json`` must reproduce the document's statements. The comparison
is order-independent, because ``openvex.document`` sorts statements by its own key
after ``overlay_vex`` has sorted by another. Three cheaper checks come with it and
catch what re-derivation cannot: the document ``@id`` and ``version`` must be the
ones ``overlay_vex`` would mint for this run and generation, the document
``timestamp`` must be the manifest's ``frozen_at``, and the overlay's recorded
``manifest_digest`` must be the manifest's own.

``--approved-by`` has no default. Approval is a human act, and reading a git
identity or a shell login as though it were one would be a false claim about a
person - the same reason ``--author`` has no default in ``overlay_vex.py``. It is
inside ``content_digest``: who approved is part of the claim. ``approved_at`` is
outside it, the way ``built_at`` is outside an evidence bundle's digest, so that
re-recording an identical approval can be a no-op.

``registry/builds/index.jsonl`` is left alone. That line is written at
registration, before any generation exists, and a second line for the same build
id is exactly what ``register.py`` refuses; per-build ``vex/index.jsonl`` is the
catalogue of approvals.

Usage:
    python -m tools.aaa.register_vex --run runs/<run-id> --registry registry \\
        --approved-by <reviewer>
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import pathlib
import shutil

from ..sbom import openvex, spdxio
from . import overlay_vex

SCHEMA = "aaa.vex-approval/1"

DOCUMENT = "openvex.json"
APPROVAL = "approval.json"

# Outside the digest, and each for its own reason. `approved_at` is a wall clock, so
# an identical approval recorded twice would otherwise be two different bodies and
# could never be a no-op. `content_digest` cannot cover itself.
DIGEST_EXCLUDED = ("content_digest", "approved_at")

# What the run has to hold. Named here so a missing input is one message rather than
# a traceback from whichever read happened to come first.
REQUIRED = (
    DOCUMENT,
    "openvex-check.json",
    "overlay.json",
    "manifest.json",
    "registration.json",
    "normalized.index.json",
)


def approval_digest(record: dict) -> str:
    return spdxio.sha256_canonical(
        {key: value for key, value in record.items() if key not in DIGEST_EXCLUDED}
    )


def statements_digest(statements: list[dict]) -> str:
    """A digest of a statement list that does not depend on its order.

    `overlay_vex` sorts by (vulnerability, first product); `openvex.document` sorts
    by its own key afterwards. Both orders say the same thing, so comparing the
    sequences reported every document as not matching its own overlay.
    """
    return spdxio.sha256_canonical(
        sorted(
            json.dumps(statement, sort_keys=True, separators=(",", ":"))
            for statement in statements
        )
    )


def _action_statement(document: dict) -> str:
    """The one policy sentence `overlay_vex` repeated on every `affected` statement.

    Read back from the document because re-derivation needs it and nothing else in
    the run records it: `policy/triage-policy.yaml` may have moved on since the
    document was written, and the question here is whether this document matches
    this overlay, not whether policy still says the same thing.
    """
    actions = {
        statement.get("action_statement", "")
        for statement in document.get("statements") or []
        if statement.get("status") == "affected"
    }
    if len(actions) > 1:
        raise SystemExit(
            f"{DOCUMENT} carries {len(actions)} different action statements on its "
            "affected statements. tools/aaa/overlay_vex.py writes one policy "
            "sentence on all of them, so this document was not produced by it and "
            "cannot be matched against an overlay."
        )
    return actions.pop() if actions else ""


def _differences(recorded: dict, offered: dict, prefix: str = "") -> list[str]:
    """What differs in the claim, over the digested body only.

    `approved_at` is left out because it differs on every re-recording and is not
    part of what the approval asserts, so naming it would bury the field that
    actually moved among noise that always does.
    """
    if not prefix:
        recorded = {k: v for k, v in recorded.items() if k not in DIGEST_EXCLUDED}
        offered = {k: v for k, v in offered.items() if k not in DIGEST_EXCLUDED}
    out = []
    for key in sorted(set(recorded) | set(offered)):
        path = f"{prefix}{key}"
        left = recorded.get(key, "<absent>")
        right = offered.get(key, "<absent>")
        if isinstance(left, dict) and isinstance(right, dict):
            out += _differences(left, right, path + ".")
        elif left != right:
            out.append(f"{path}: recorded {left!r}, offered {right!r}"[:300])
    return out


def _in_catalogue(vex: pathlib.Path, generation: int) -> bool:
    catalogue = vex / "index.jsonl"
    if not catalogue.exists():
        return False
    return any(
        json.loads(line)["generation"] == generation
        for line in catalogue.read_text().splitlines()
        if line.strip()
    )


def _conformant(run: pathlib.Path, document: dict, sha256: str) -> dict:
    check = spdxio.read_json(run / "openvex-check.json")
    checked = (check.get("document") or {}).get("sha256")
    if checked != sha256:
        raise SystemExit(
            f"openvex-check.json checked {checked}, and {run / DOCUMENT} is "
            f"{sha256}. The verdict is about a different document, so it cannot "
            "vouch for this one; re-run scripts/openvex.sh over this run."
        )
    if not (check.get("structural") or {}).get("conformant"):
        problems = (check.get("structural") or {}).get("problems") or []
        raise SystemExit(
            "the structural check found this document non-conformant, so it must "
            "not be recorded as approved: "
            + "; ".join(problems[:5] or ["no problems listed"])
        )
    # Asked again rather than taken on trust. The check file is an ordinary file in a
    # run directory; the document is what the registry will carry.
    problems = openvex.validate(document)
    if problems:
        raise SystemExit(
            "openvex-check.json says conformant and tools/sbom/openvex disagrees "
            "now: " + "; ".join(problems[:5])
        )
    return check


def _matches_overlay(
    run: pathlib.Path, document: dict, overlay: dict, manifest: dict
) -> None:
    """That this document is the one this overlay produced. See the module docstring."""
    generation = overlay["generation"]
    expected_id = overlay_vex.doc_id(overlay["run_id"], generation)
    if document.get("@id") != expected_id or document.get("version") != generation:
        raise SystemExit(
            f"{DOCUMENT} is {document.get('@id')!r} version "
            f"{document.get('version')!r}, and this run's overlay is generation "
            f"{generation} of {overlay['run_id']} ({expected_id}). The document and "
            "the overlay are not from the same pass."
        )
    if document.get("timestamp") != manifest.get("frozen_at"):
        raise SystemExit(
            f"{DOCUMENT} is stamped {document.get('timestamp')!r} and manifest.json "
            f"was frozen at {manifest.get('frozen_at')!r}. The document was built "
            "against a different freeze of this run."
        )
    if overlay.get("manifest_digest") != manifest.get("content_digest"):
        raise SystemExit(
            f"overlay.json cites manifest {overlay.get('manifest_digest')} and "
            f"manifest.json is {manifest.get('content_digest')}. The manifest has "
            "been re-frozen under the overlay."
        )
    normalized = spdxio.read_json(run / "normalized.index.json")
    rederived, _, _, _ = overlay_vex.build(
        overlay, normalized, _action_statement(document)
    )
    if statements_digest(rederived) != statements_digest(document["statements"]):
        raise SystemExit(
            f"restating overlay.json produces {len(rederived)} statement(s) that "
            f"are not the {len(document['statements'])} in {DOCUMENT}. The overlay "
            "has been re-run underneath the document, so this pair is not what was "
            "reviewed. Produce the document again from this overlay "
            "(scripts/openvex.sh) and have that reviewed."
        )


def build_approval(run: pathlib.Path, registry: pathlib.Path, approved_by: str) -> dict:
    missing = [name for name in REQUIRED if not (run / name).exists()]
    if missing:
        raise SystemExit(
            f"{run} is missing {', '.join(missing)}. An approval records a document "
            "produced by a run, and every one of these is part of establishing that."
        )

    document = spdxio.read_json(run / DOCUMENT)
    overlay = spdxio.read_json(run / "overlay.json")
    manifest = spdxio.read_json(run / "manifest.json")
    registration = spdxio.read_json(run / "registration.json")
    sha256 = spdxio.sha256_file(run / DOCUMENT)

    check = _conformant(run, document, sha256)
    _matches_overlay(run, document, overlay, manifest)

    build_id = registration["build_id"]
    entry = registry / "builds" / build_id / "registration.json"
    if not entry.exists():
        raise SystemExit(
            f"{build_id} has no entry at {entry.parent}. A generation is approved "
            "against a registered build; there is nothing here to attach it to."
        )
    registered = spdxio.read_json(entry)["registration_digest"]
    if registered != registration["registration_digest"]:
        raise SystemExit(
            f"the run was assessed against registration "
            f"{registration['registration_digest']} and {build_id} is registered as "
            f"{registered}. The approval would cite a registration that is not the "
            "one in the registry."
        )

    tally = collections.Counter(
        statement["status"] for statement in document["statements"]
    )
    record = {
        "schema": SCHEMA,
        "build_id": build_id,
        "generation": overlay["generation"],
        "run_id": overlay["run_id"],
        "document": {
            "file": DOCUMENT,
            "sha256": sha256,
            "id": document["@id"],
            "version": document["version"],
            "statements": dict(sorted(tally.items())),
            "statements_total": len(document["statements"]),
        },
        # Citations, not containment: this is what ties the approval to the build's
        # freeze without the freeze having to cover the approval.
        "cites": {
            "registration_digest": registration["registration_digest"],
            "overlay_digest": overlay["content_digest"],
            "manifest_digest": manifest["content_digest"],
        },
        "approved_by": approved_by,
        # Both claims, kept apart the way openvex.check keeps them: ours is complete
        # and uncorroborated, the reference implementation's is that a parser loaded
        # the document.
        "checks": {
            "conformant": check["conformant"],
            "structural": check["structural"],
            "reference": check.get("reference"),
        },
        "approved_at": dt.datetime.now(dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }
    record["content_digest"] = approval_digest(record)
    return record


def record(run: pathlib.Path, registry: pathlib.Path, approved_by: str) -> dict:
    approval = build_approval(run, registry, approved_by)
    generation = approval["generation"]
    vex = registry / "builds" / approval["build_id"] / "vex"
    target = vex / f"gen{generation}"

    if target.exists():
        if not (target / APPROVAL).exists():
            raise SystemExit(
                f"{target} exists without {APPROVAL}. Half an approval is not an "
                "approval; remove the directory deliberately and record again."
            )
        existing = spdxio.read_json(target / APPROVAL)
        if existing["content_digest"] == approval["content_digest"]:
            return {"action": "noop", "approval": approval, "path": target}
        raise SystemExit(
            f"generation {generation} of {approval['build_id']} is already recorded "
            "with different content, and an approved generation is immutable:\n  "
            + "\n  ".join(_differences(existing, approval))
            + "\nCorrections are inputs, never edits (invariant 7): a better "
            "derivation reaches the registry as the next generation."
        )

    if _in_catalogue(vex, generation):
        raise SystemExit(
            f"generation {generation} is in {vex / 'index.jsonl'} but "
            f"{target} is not on disk. The catalogue is the record; deleting the "
            "directory does not un-approve the generation, and appending a second "
            "line for it makes the record say two things."
        )

    target.mkdir(parents=True)
    # Copied rather than rewritten: what the registry carries has to be the bytes the
    # reviewer approved, and re-serialising JSON is a different file with the same
    # meaning, which `document.sha256` would then no longer describe.
    shutil.copy2(run / DOCUMENT, target / DOCUMENT)
    spdxio.write_json(target / APPROVAL, approval)

    with open(vex / "index.jsonl", "a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "build_id": approval["build_id"],
                    "generation": generation,
                    "run_id": approval["run_id"],
                    "path": f"gen{generation}",
                    "document_sha256": approval["document"]["sha256"],
                    "content_digest": approval["content_digest"],
                    "approved_by": approval["approved_by"],
                    "approved_at": approval["approved_at"],
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            + "\n"
        )
    return {"action": "recorded", "approval": approval, "path": target}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="the run directory")
    parser.add_argument("--registry", required=True)
    parser.add_argument(
        "--approved-by",
        required=True,
        help="who approved it; there is no default, because approval is a human act",
    )
    args = parser.parse_args(argv)

    result = record(
        pathlib.Path(args.run), pathlib.Path(args.registry), args.approved_by
    )
    approval = result["approval"]
    if result["action"] == "noop":
        print(
            f"generation {approval['generation']} of {approval['build_id']} is "
            f"already recorded with identical content at {result['path']}"
        )
        return 0
    print(f"recorded generation {approval['generation']} of {approval['build_id']}")
    print(f"  document     {approval['document']['sha256']}")
    print(f"  approval     {approval['content_digest']}")
    print(f"  approved by  {approval['approved_by']}")
    print(f"  cites        registration {approval['cites']['registration_digest']}")
    print(
        "  statements   "
        + ", ".join(
            f"{count} {status}"
            for status, count in approval["document"]["statements"].items()
        )
    )
    print(f"  at           {result['path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
