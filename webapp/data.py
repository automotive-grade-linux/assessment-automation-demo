# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Read the registry and a run, and say which records need a person.

Everything here reads. No file under `registry/` or `runs/` is opened for writing by
this module, and the one rule it applies to a record is imported rather than restated:
`tools.aaa.overlay.build` decides whether a `not_affected` may stand, and
`tools.aaa.record_approval.approved_keys` decides what a generation's delta carries.

The queue is the one derived thing, and its definition is three named reasons and one
exclusion:

    routed to L4                 `tools/aaa/route.py` settled that no inference helps
    proposal is not_affected     invariant 3: a named justification, the full evidence
                                 set and a human
    proposal is under_investigation
                                 nobody has settled it
    unless the scope excluded it  a host tool cannot be in the product, so a product
                                 vulnerability response does not need a person for it

A record may carry more than one reason, so the queue is a union and every count states
which reason it counts. On the reference build the three are 25, 1 and 20, the union is
38 of 23,280 records, and 153 records are out of the product's scope.

## What invalidates the cache

Two levels, because one key cannot answer both questions.

`scored.jsonl` is 44 MB, so parsing it is keyed on that one file's version and nothing
else. Everything else is keyed on the whole run directory: the name, modification time
and size of each top-level entry. Both halves matter. Keying the `Run` on
`scored.jsonl` hides a regenerated `openvex.json`, which `just openvex <run>` writes
long after the assessment; and mtime alone misses a write landing in the same
millisecond as the previous newest one, because this filesystem reports `st_mtime_ns`
in whole milliseconds. Size closes that.

Three limits worth knowing. Inside a subdirectory only the directory's own mtime is
seen, so a file edited in place under `delta/` is invisible - `delta/` holds thousands
of files and walking them per request would cost more than it buys. The registry is not
in the run directory, so `builds()`, `approvals()` and `Run.approval` re-read on every
call: an approval arriving from the GitHub path changes `registry/` and no run file. And
a run id does not name a run, the directory does, so the cache is keyed on the resolved
path - `AAA_RUNS` decides which registry this is reading and two of them can hold the
same id.
"""

from __future__ import annotations

import functools
import json
import os
import pathlib
import re

import yaml

from tools.aaa import overlay as overlay_rule
from tools.aaa import record_approval
from tools.sbom import spdxio

REPO = pathlib.Path(__file__).resolve().parents[1]

# A run id and a build id arrive from a URL, so they are checked against a pattern
# and the resolved path is checked to be inside the directory it should be. This is
# a trust boundary: without both, `../../etc/passwd` is a run id.
SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

QUEUE_REASONS = {
    "routed_to_L4": "routed to L4: no inference settles it, so a person decides",
    "toward_not_affected": (
        "the proposal moves toward not_affected, which needs a justification from "
        "the vocabulary, its full evidence set and a human (invariant 3)"
    ),
    "under_investigation": (
        "the proposal is under_investigation: nobody has settled it, and the status "
        "says that instead of implying an answer"
    ),
}

RISK_INCREASING = overlay_rule.RISK_INCREASING


def registry_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("AAA_REGISTRY") or REPO / "registry")


def runs_dir() -> pathlib.Path:
    return pathlib.Path(os.environ.get("AAA_RUNS") or REPO / "runs")


class NotFound(Exception):
    """A build or run the caller named does not exist, or is not ours to serve."""


def _within(parent: pathlib.Path, name: str) -> pathlib.Path:
    if not SAFE.match(name):
        raise NotFound(f"{name!r} is not a build or run identifier")
    path = (parent / name).resolve()
    if not path.is_dir() or parent.resolve() not in path.parents:
        raise NotFound(f"no such directory: {name}")
    return path


def _read_json(path: pathlib.Path, default=None):
    if not path.exists():
        return default
    return json.loads(path.read_text())


def _read_jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ------------------------------------------------------------------ the registry


def builds() -> list[dict]:
    """The registered builds, each with its approved generations and its runs on disk.

    `registry/builds/index.jsonl` is the catalogue written at registration;
    `vex/index.jsonl` under each entry is the catalogue of approvals, which arrive
    generations later. Two files because they answer different questions, and
    `tools/aaa/register_vex.py` says why the second is not folded into the first.
    """
    entries = _read_jsonl(registry_dir() / "builds" / "index.jsonl")
    for entry in entries:
        build_id = entry["build_id"]
        entry["approvals"] = approvals(build_id)
        entry["runs"] = runs_for(build_id)
    return entries


def approvals(build_id: str) -> list[dict]:
    path = registry_dir() / "builds" / build_id / "vex" / "index.jsonl"
    return sorted(_read_jsonl(path), key=lambda a: a["generation"])


def approval_of(build_id: str, generation: int) -> dict | None:
    for approval in approvals(build_id):
        if approval["generation"] == generation:
            return approval
    return None


def runs_for(build_id: str) -> list[str]:
    root = runs_dir()
    if not root.is_dir():
        return []
    return sorted(
        path.name
        for path in root.iterdir()
        if path.is_dir() and path.name.startswith(f"{build_id}-")
    )


def run_ids() -> list[str]:
    root = runs_dir()
    if not root.is_dir():
        return []
    return sorted(
        path.name for path in root.iterdir() if (path / "manifest.json").exists()
    )


# ------------------------------------------------------------------ one run


class Run:
    """One assessment run, read from its directory.

    Attributes are loaded on first use. A missing artefact is None rather than an
    error: a run mid-pipeline has some of these and not others, and a page that
    said nothing about a run whose severity snapshot had not been built yet would
    be less useful than one that says which part is absent.
    """

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.path = _within(runs_dir(), run_id)

    def _json(self, name: str, default=None):
        return _read_json(self.path / name, default)

    @functools.cached_property
    def manifest(self) -> dict:
        return self._json("manifest.json", {}) or {}

    @functools.cached_property
    def registration(self) -> dict:
        return self._json("registration.json", {}) or {}

    @functools.cached_property
    def overlay(self) -> dict:
        return self._json("overlay.json", {}) or {}

    @functools.cached_property
    def openvex(self) -> dict:
        return self._json("openvex.json", {}) or {}

    @functools.cached_property
    def openvex_check(self) -> dict:
        return self._json("openvex-check.json", {}) or {}

    @functools.cached_property
    def openvex_consumer(self) -> dict:
        return self._json("openvex-consumer.json", {}) or {}

    @functools.cached_property
    def metrics(self) -> dict:
        return self._json("metrics.json", {}) or {}

    @functools.cached_property
    def package_view(self) -> dict:
        return self._json("package-view.json", {}) or {}

    @functools.cached_property
    def justification_proposals(self) -> dict:
        """What the L3 Skill proposed, keyed by CVE, as tools/ recounted it.

        The model writes what is missing and who has to supply it, and none of that
        reached a screen: the reviewer saw the gate's one-line reason and nothing about
        the two ids only a person can settle. An answer nobody reads is an answer nobody
        acts on.
        """
        report = self._json("justification-proposals.json", {}) or {}
        by_cve = {}
        for item in report.get("accepted") or []:
            by_cve.setdefault(item["cve"], {})["accepted"] = item
        for item in report.get("declined") or []:
            by_cve.setdefault(item["cve"], {})["declined"] = item
        return by_cve

    @functools.cached_property
    def normalized(self) -> dict:
        return self._json("normalized.index.json", {}) or {}

    @functools.cached_property
    def spdx_validation(self) -> dict:
        return self._json("spdx-validation.json", {}) or {}

    @functools.cached_property
    def severity(self) -> dict:
        return self._json("severity.json", {}) or {}

    # ------------------------------------------- which format, at which version

    # A reviewer approves a document in a named format at a named version, so both
    # belong in the navigation rather than in the artefact they would have to open.
    # The version is read off the document every time. A constant typed here would be
    # a second claim about the document, and nothing would reconcile the two.

    @functools.cached_property
    def spdx_context(self) -> str:
        return (self.normalized_spdx_head or {}).get("@context") or ""

    @functools.cached_property
    def normalized_spdx_head(self) -> dict | None:
        """The document's `@context`, without loading its graph.

        Read with a bounded prefix scan rather than `json.load`: the reduced document
        is a megabyte here and the same code path would be handed a gigabyte if
        anyone ever pointed it at an image SBOM.
        """
        path = self.path / "normalized.spdx.json"
        if not path.exists():
            return None
        head = path.read_text()[:4096]
        match = re.search(r'"@context"\s*:\s*"([^"]+)"', head)
        return {"@context": match.group(1)} if match else {}

    @functools.cached_property
    def spdx_version(self) -> str:
        """SPDX's own answer: the `specVersion` its CreationInfo elements carry.

        Every value found is reported. A document stating two spec versions is a fact
        about that document, and collapsing it to the first would hide it.
        """
        path = self.path / "normalized.spdx.json"
        if not path.exists():
            return "no document"
        found = sorted(
            {
                element["specVersion"]
                for element in spdxio.graph(path)
                if element.get("specVersion")
            }
        )
        return ", ".join(found) or "not stated"

    @functools.cached_property
    def openvex_version(self) -> str:
        """OpenVEX's own answer: the namespace version in `@context`."""
        context = self.openvex.get("@context") or ""
        if not context:
            return "no document"
        return context.rstrip("/").rsplit("/", 1)[-1] or "not stated"

    @property
    def spdx_label(self) -> str:
        return f"SPDX {self.spdx_version}"

    @property
    def openvex_label(self) -> str:
        return f"OpenVEX {self.openvex_version}"

    # ------------------------------------------------------ the frozen copies

    def registry_artefact(self, name: str) -> pathlib.Path | None:
        """The registered copy of one artefact, if the build has an entry."""
        path = registry_dir() / "builds" / self.build_id / name
        return path if path.exists() else None

    def sibling_runs(self) -> list[str]:
        """Other runs of the same build: the other generations, in run-id order."""
        return [run_id for run_id in runs_for(self.build_id) if run_id != self.run_id]

    @functools.cached_property
    def affected_files(self) -> dict:
        return self._json("affected-files.json", {}) or {}

    @property
    def build_id(self) -> str:
        return self.registration.get("build_id") or self.run_id.rsplit("-", 1)[0]

    @property
    def generation(self) -> int | None:
        return self.overlay.get("generation")

    @property
    def manifest_digest(self) -> str:
        return self.manifest.get("content_digest") or "no manifest.json in this run"

    # -------------------------------------------------------------- the queue

    @functools.cached_property
    def _records(self) -> tuple[dict, ...]:
        """The 44 MB parse, kept on its own key so another artefact cannot cost it."""
        scored = self.path / "scored.jsonl"
        if not scored.exists():
            return ()
        return _parsed_records(str(scored), _file_stamp(scored))

    @functools.cached_property
    def record_count(self) -> int:
        return len(self._records)

    @functools.cached_property
    def queue(self) -> list[dict]:
        """The records that need a person, each carrying why.

        Ordered by priority score descending, because that is what the ranking
        signals are for. `priority_incomplete` records sort by a score that is
        missing a signal, so the flag travels with the row rather than being
        implied by the position.
        """
        out = []
        for record in self._records:
            reasons = queue_reasons(record)
            if reasons:
                out.append({**record, "queue_reasons": reasons})
        out.sort(
            key=lambda r: -((r.get("score") or {}).get("priority_score") or 0.0),
        )
        return out

    @functools.cached_property
    def queue_counts(self) -> dict[str, int]:
        counts = {key: 0 for key in QUEUE_REASONS}
        for record in self.queue:
            for key in record["queue_reasons"]:
                counts[key] += 1
        counts["union"] = len(self.queue)
        counts["needs_nobody"] = self.record_count - len(self.queue)
        return counts

    @functools.cached_property
    def rejected_not_affected(self) -> dict[tuple[str, str], dict]:
        """What `tools/aaa/overlay.py` would drop, keyed by (component, CVE).

        Called rather than reproduced. The wording a page shows for what is missing
        is the writer's own wording, so the interface cannot promise something the
        writer will refuse.
        """
        candidates = [
            record
            for record in self._records
            if (record.get("proposal") or {}).get("status")
            and record["proposal"]["status"] not in RISK_INCREASING
            and record.get("cve")
        ]
        if not candidates or not self.manifest:
            return {}
        _, _, rejected = overlay_rule.build(
            candidates,
            self.manifest,
            self.generation or 1,
            None,
            # The writer takes the `justifications` mapping, not the whole policy
            # document. Handing it the document made every justification unknown and
            # every not_affected rejected, which is a rule reimplemented by accident.
            requirements()["justifications"],
        )
        return {(item["component"], item["cve"]): item for item in rejected}

    @functools.cached_property
    def delta_keys(self) -> set[tuple[str, str]]:
        """The (component, CVE) pairs a reviewer would be approving.

        Read through `tools/aaa/record_approval.approved_keys`, the same function the
        write path uses, so the page and the record cannot disagree about what an
        approval covered.
        """
        if not (self.path / "delta").is_dir():
            return set()
        return record_approval.approved_keys(self.path)

    @functools.cached_property
    def delta(self) -> list[dict]:
        """Every statement this generation moved, as `tools/aaa/overlay.py` wrote it.

        One file per statement under `delta/`, each carrying `added`, `changed` with what
        it changed from, or `withdrawn`. Read rather than recomputed: the delta is what the
        overlay decided, and a second comparison here could disagree with the document a
        reviewer is approving.
        """
        directory = self.path / "delta"
        if not directory.is_dir():
            return []
        entries = []
        for path in sorted(directory.glob("*.json")):
            entry = _read_json(path)
            if isinstance(entry, dict) and entry.get("statement"):
                entries.append(entry)
        return entries

    def findings_of(self, component: str, cve: str) -> list[dict]:
        """What people have established about this record, newest last.

        From `corpus/findings/`, not from the run: a finding is durable, and a run that has
        not been re-derived since it was recorded would show nothing.
        """
        path = REPO / "corpus" / "findings" / f"{component}.yaml"
        if not path.is_file():
            return []
        document = yaml.safe_load(path.read_text()) or {}
        return [
            finding for finding in document.get("findings") or []
            if finding.get("cve") == cve
        ]

    def record(self, component: str, cve: str) -> dict:
        for record in self.queue:
            if record["component"]["name"] == component and record.get("cve") == cve:
                return record
        raise NotFound(f"{cve} on {component} is not in this run's queue")

    def severity_of(self, cve: str) -> dict:
        return (self.severity.get("entries") or {}).get(cve) or {}

    def affected_files_of(self, cve: str) -> dict:
        bundle = self.affected_files
        return {
            "files": (bundle.get("affected_files") or {}).get(cve) or [],
            "provenance": (bundle.get("provenance") or {}).get(cve),
            "strength": (bundle.get("strength") or {}).get(cve),
            "note": (bundle.get("notes") or {}).get(cve),
        }

    @property
    def approval(self) -> dict | None:
        """The registry's approval for this generation, if one was already written.

        Not cached: the registry is not in the run directory, so the run's stamp says
        nothing about it, and it is two small files to read.

        This is the either/or with GitHub Actions. Both paths write approvals through
        `scripts/register-vex.sh`, which refuses a second and different one, so reading
        the registry first means the interface says so rather than offering a button
        that would fail.
        """
        if self.generation is None:
            return None
        return approval_of(self.build_id, self.generation)


def queue_reasons(record: dict) -> list[str]:
    """Why this record needs a person, or an empty list if it does not.

    A record the triage scope excluded needs nobody, whatever its proposal says. The
    scope is stamped by `tools/yocto/partition.py` from the SBOM's own native flag and
    acted on by `tools/aaa/route.py`, so this is the queue agreeing with the routing
    rather than a second rule. On the reference build, reading the proposal alone puts 17
    records about host tools in a product's queue.

    The statement itself stays. `under_investigation` on a build tool is true, and the
    overlay says it; what changes is whose attention it asks for.
    """
    if record.get("product_scope") == "native":
        return []
    reasons = []
    if (record.get("routing") or {}).get("layer") == "L4":
        reasons.append("routed_to_L4")
    status = (record.get("proposal") or {}).get("status")
    if status == "not_affected":
        reasons.append("toward_not_affected")
    elif status == "under_investigation":
        reasons.append("under_investigation")
    return reasons


@functools.lru_cache(maxsize=1)
def requirements() -> dict:
    return yaml.safe_load((REPO / "policy/evidence-requirements.yaml").read_text())


def justification_requirement(name: str | None) -> dict | None:
    """What `policy/evidence-requirements.yaml` demands for one justification."""
    return (requirements().get("justifications") or {}).get(name or "")


@functools.lru_cache(maxsize=1)
def triage_policy() -> dict:
    return yaml.safe_load((REPO / "policy/triage-policy.yaml").read_text())


def human_statement_pairs() -> list[tuple[str, str]]:
    """The (justification, evidence id) pairs a person may state, from policy.

    A justification `decidable_by: human`, and within it the ids marked
    `satisfied_by: human_statement`. Offering anything else would be offering a control
    `tools/aaa/record_finding.py` refuses: a read is not a sentence.
    """
    policy = requirements()
    out = []
    for justification, rule in sorted((policy.get("justifications") or {}).items()):
        if rule.get("decidable_by") != "human":
            continue
        for name in rule.get("requires") or []:
            semantics = (policy.get("evidence_ids") or {}).get(name) or {}
            if semantics.get("satisfied_by") == "human_statement":
                out.append((justification, name))
    return out


def improvement_targets() -> list[str]:
    """Where a correction may be routed, in the policy's order.

    From the policy rather than from a list of our own: a target the page offered and
    `scripts/classify-improvement.sh` rejected would be a control that cannot work.
    """
    return list(triage_policy().get("improvement_targets") or {})


@functools.lru_cache(maxsize=4)
def _parsed_records(scored: str, _stamp: tuple) -> tuple[dict, ...]:
    """`scored.jsonl`, parsed once per version of that file.

    Keyed on the file rather than on the run, so replacing any other artefact does not
    pay for this again. A tuple because it is shared between every `Run` that key
    outlives, and a list would invite one of them to mutate what the others read.
    """
    return tuple(_read_jsonl(pathlib.Path(scored)))


@functools.lru_cache(maxsize=8)
def _cached_run(path: str, _stamp: tuple) -> Run:
    """Keyed on the directory, not on the run id.

    A run id is not unique across registries: `AAA_RUNS` picks which one, and two
    directories can hold the same id. Keying on the id alone served one directory's run
    for another's, which looked like a run whose artefacts had all gone missing.
    """
    return Run(pathlib.Path(path).name)


def _file_stamp(path: pathlib.Path) -> tuple:
    """One file's version, as far as a stat can tell.

    Modification time and size, because time alone is not enough: this filesystem
    reports `st_mtime_ns` in whole milliseconds, and `just openvex <run>` writes three
    artefacts in a row. It is one stat either way.

    # ponytail: a rewrite inside one millisecond that also keeps the byte count is
    # still invisible. Hash the bytes if that ever stops being hypothetical; the
    # artefacts here run to tens of megabytes and reading them per request would cost
    # more than the case is worth.
    """
    stat = path.stat()
    return (stat.st_mtime_ns, stat.st_size)


def _stamp(path: pathlib.Path) -> tuple:
    """Every entry of the run directory, with its version.

    Any artefact a page reads moves this, which is the point: keyed on `scored.jsonl`
    alone, a regenerated `openvex.json` never appears.

    # ponytail: top level only, so a file edited in place inside delta/ is not seen.
    # Walk the subdirectories if that stops being a hand edit: delta/ is thousands of
    # files and stating them per request would cost more than it buys.
    """
    return tuple(
        sorted((entry.name, *_file_stamp(entry)) for entry in path.iterdir())
    )


def run(run_id: str) -> Run:
    """One run, rebuilt whenever anything in its directory changes."""
    path = _within(runs_dir(), run_id)
    return _cached_run(str(path), _stamp(path))
