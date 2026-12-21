# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Server-rendered HTML for the review pages, in English or Japanese.

Every page ends with the run id and the manifest digest, because AGENTS.md's
"Reporting numbers" applies to a screen too: a figure without a snapshot is not a
measurement, and a reviewer who quotes a count off a dashboard is
quoting it out of this repository.

The prose on these pages is quoted from the artefacts rather than paraphrased. The
three OpenVEX checks in particular say three different things, and each one's
strength is in its own wording: ours is conformance, `vexctl`'s is that a parser
loaded the document, and the consumer's is what one could act on today. Rewriting
any of them into a single "valid" is how a weak claim becomes a strong one.

Which is also the line the translation stops at. `t()` renders what this application
wrote; a value read out of an artefact is shown in the artefact's own words in either
language, and `webapp/i18n.py` says why. Terms carry a `?` instead of being translated
in place - `not_affected` is a value in a document, not a phrase.

No CDN, no framework, no build step. The stylesheet and the twenty lines of
JavaScript are in this file, because a build machine has no network and a review
surface is not the place to introduce a package manager. The `?` popups are HTML's own
`popover`, so they are not part of that twenty lines at all.

Labels - table headers, `dl` keys, card captions - are inserted as HTML rather than
escaped, because they come from this file and from `glossary.mark`, which returns
markup. Everything read from an artefact still goes through `e()`.
"""

from __future__ import annotations

import collections
import html
import json
import urllib.parse

from . import correct, data, glossary, i18n
from . import finding as finding_module

t = i18n.t

CSS = """
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.5 ui-sans-serif, system-ui, sans-serif;
       background: Canvas; color: CanvasText; }
header { padding: .6rem 1rem; border-bottom: 1px solid #8888;
         display: flex; gap: 1rem; align-items: baseline; flex-wrap: wrap; }
header b { font-size: 1rem; }
header .lang { margin-left: auto; }
nav a { margin-right: .8rem; }
main { padding: 1rem; }
footer { padding: .8rem 1rem; border-top: 1px solid #8888; margin-top: 2rem;
         font-size: 12px; }
h1 { font-size: 1.3rem; margin: 0 0 .3rem; }
h2 { font-size: 1.05rem; margin: 1.6rem 0 .4rem; }
h3 { font-size: .95rem; margin: 1.1rem 0 .3rem; }
p.lede { margin: .2rem 0 1rem; max-width: 60rem; }
code, kbd, .mono, td.mono { font-family: ui-monospace, SFMono-Regular, monospace;
       font-size: 12px; }
table { border-collapse: collapse; width: 100%; margin: .4rem 0 1rem; }
th, td { border: 1px solid #8884; padding: .25rem .45rem; text-align: left;
         vertical-align: top; }
th { background: #8882; position: sticky; top: 0; cursor: pointer;
     white-space: nowrap; }
tbody tr:hover { background: #8881; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.tag { display: inline-block; padding: 0 .35rem; border: 1px solid #8886;
       border-radius: .2rem; font-size: 11px; white-space: nowrap; }
.affected { background: #d32f2f22; }
.under_investigation { background: #f9a82522; }
.not_affected { background: #2e7d3222; }
.cards { display: flex; gap: .8rem; flex-wrap: wrap; margin: .6rem 0 1rem; }
.card { border: 1px solid #8886; border-radius: .3rem; padding: .5rem .7rem;
        min-width: 9rem; }
.card b { display: block; font-size: 1.5rem; font-variant-numeric: tabular-nums; }
.card span { font-size: 12px; }
.note { border-left: 3px solid #8886; padding: .3rem .7rem; margin: .5rem 0;
        max-width: 62rem; }
.refused { border-left-color: #d32f2f; }
.ok { border-left-color: #2e7d32; }
dl.kv { display: grid; grid-template-columns: max-content 1fr; gap: .1rem .8rem;
        margin: .3rem 0 1rem; }
dl.kv dt { font-weight: 600; }
dl.kv dd { margin: 0; }
input[type=search] { padding: .3rem .5rem; min-width: 18rem; }
details { margin: .2rem 0; }
summary { cursor: pointer; }
form.approve, form.correct, form.finding { border: 1px solid #8886;
                             border-radius: .3rem; padding: .7rem; max-width: 62rem; }
pre { background: #8881; padding: .5rem; overflow-x: auto; font-size: 12px; }
ul.tight { margin: .2rem 0; padding-left: 1.2rem; }
/* The `?` on a term, and the popup it opens. `popover` is HTML's, so there is no
   JavaScript behind either. */
button.q { margin-left: .25rem; padding: 0 .3rem; font-size: 10px; line-height: 1.4;
           border: 1px solid #8886; border-radius: 50%; background: #8882;
           color: inherit; cursor: help; vertical-align: super; }
button.q:hover { background: #8884; }
[popover].gloss { max-width: 34rem; border: 1px solid #8888; border-radius: .3rem;
                  padding: .8rem 1rem; background: Canvas; color: CanvasText;
                  font-size: 13px; }
[popover].gloss p { margin: .4rem 0; }
[popover].gloss ul { margin: .3rem 0; padding-left: 1.2rem; }
[popover]::backdrop { background: #0004; }
"""

JS = """
// Two behaviours, and nothing else runs on these pages.
function aaaFilter(input, id) {
  const needle = input.value.toLowerCase();
  const body = document.getElementById(id).tBodies[0];
  let shown = 0;
  for (const row of body.rows) {
    const hit = row.textContent.toLowerCase().includes(needle);
    row.hidden = !hit;
    if (hit) shown++;
  }
  const out = document.getElementById(id + '-count');
  if (out) out.textContent = AAA_ROWS.replace('{shown}', shown)
                                     .replace('{total}', body.rows.length);
}
document.addEventListener('click', function (event) {
  const th = event.target.closest('th[data-sort]');
  if (!th) return;
  const table = th.closest('table');
  const body = table.tBodies[0];
  const column = th.cellIndex;
  const numeric = th.classList.contains('num');
  const descending = th.dataset.sort !== 'desc';
  const rows = Array.from(body.rows);
  rows.sort(function (a, b) {
    const x = a.cells[column].textContent.trim();
    const y = b.cells[column].textContent.trim();
    const cmp = numeric ? (parseFloat(x) || 0) - (parseFloat(y) || 0)
                        : x.localeCompare(y);
    return descending ? -cmp : cmp;
  });
  for (const row of rows) body.appendChild(row);
  for (const other of table.tHead.rows[0].cells) delete other.dataset.sort;
  th.dataset.sort = descending ? 'desc' : 'asc';
});
"""


def e(value) -> str:
    """Escape anything, including None and a list, for a cell."""
    if value is None:
        return f'<span class="tag">{t("not recorded")}</span>'
    if isinstance(value, bool):
        return t("yes") if value else t("no")
    if isinstance(value, (list, tuple)):
        return "<br>".join(e(item) for item in value) if value else ""
    if isinstance(value, dict):
        return f"<code>{html.escape(json.dumps(value, sort_keys=True))}</code>"
    return html.escape(str(value))


def q(**params) -> str:
    kept = {k: v for k, v in params.items() if v}
    return ("?" + urllib.parse.urlencode(kept)) if kept else ""


def page(title: str, body: str, run: data.Run | None = None) -> bytes:
    attribution = (
        t("run <code>{run}</code> &middot; manifest <code>{digest}</code>").format(
            run=e(run.run_id), digest=e(run.manifest_digest)
        )
        if run
        else t("no run selected; every figure below carries the run it came from")
    )
    nav = f'<nav><a href="/">{t("Registered builds")}</a>'
    if run:
        base = f"/run/{urllib.parse.quote(run.run_id)}"
        # Verb, then exactly which format at which version: the shape
        # tools.spdx.org uses, and for its reason: a reviewer approving a document
        # should not have to open the artefact to learn what it is. Validation and
        # conformance are separate entries because they are separate questions, and
        # the navigation is where a reader meets that before the detail.
        nav += (
            f'<a href="{base}/sbom">'
            + t("Browse {label}").format(label=e(run.spdx_label))
            + f'</a><a href="{base}/spdx-validation">'
            + t("Validate {label}").format(label=e(run.spdx_label))
            + f'</a><a href="{base}/vex">'
            + t("Browse {label}").format(label=e(run.openvex_label))
            + f'</a><a href="{base}/vex-conformance">'
            + t("Conformance Check {label}").format(label=e(run.openvex_label))
            + f'</a><a href="{base}/compare">'
            + t("Compare {label} &middot; overlay").format(label=e(run.spdx_label))
            + f'</a><a href="{base}/queue">{t("Triage queue")}</a>'
            + f'<a href="{base}/generations">{t("What moved")}</a>'
            + f'<a href="{base}/packages">{t("Per package")}</a>'
        )
    nav += f'<a href="/glossary">{t("Glossary")}</a></nav>'
    switch = (
        f'<span class="lang"><a href="{i18n.switch_href()}">'
        f"{i18n.LANGUAGE_NAMES[i18n.other_language()]}</a></span>"
    )
    quoted = (
        f"<br>{i18n.QUOTED_NOTE_JA}" if i18n.language() == "ja" else ""
    )
    # The filter's row count is built in JavaScript, so its wording is handed over as
    # a template rather than assembled from two English fragments there.
    rows_template = json.dumps(t("{shown} of {total} rows shown"))
    return f"""<!doctype html>
<html lang="{i18n.language()}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)} - {t("aaa review")}</title><style>{CSS}</style></head>
<body>
<header><b>{t("aaa review")}</b>{nav}{switch}</header>
<main><h1>{e(title)}</h1>{body}</main>
{glossary.popovers()}
<footer>{attribution}<br>
{t("Figures on this page are from this run. Quote one outside the repository with the "
   "run id and the manifest digest above, and write down the denominator of any ratio. "
   "Nothing on these pages decides a status.")}{quoted}</footer>
<script>const AAA_ROWS = {rows_template};{JS}</script>
</body></html>""".encode()


# ------------------------------------------------------------------ helpers


def cards(pairs) -> str:
    return (
        '<div class="cards">'
        + "".join(
            f'<div class="card"><b>{e(value)}</b><span>{label}</span></div>'
            for label, value in pairs
        )
        + "</div>"
    )


def kv(pairs) -> str:
    return (
        '<dl class="kv">'
        + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in pairs)
        + "</dl>"
    )


def table(headers, rows, table_id=None, numeric=()) -> str:
    ident = f' id="{table_id}"' if table_id else ""
    head = "".join(
        f'<th data-sort{" class=num" if i in numeric else ""}>{h}</th>'
        for i, h in enumerate(headers)
    )
    body = "".join(
        "<tr>"
        + "".join(
            f'<td{" class=num" if i in numeric else ""}>{cell}</td>'
            for i, cell in enumerate(row)
        )
        + "</tr>"
        for row in rows
    )
    search = ""
    if table_id:
        search = (
            f'<p><input type="search" placeholder="{t("filter rows")}" '
            f"oninput=\"aaaFilter(this,'{table_id}')\">"
            f' <span id="{table_id}-count">'
            + t("{n} rows").format(n=len(rows))
            + "</span></p>"
        )
    return f"{search}<table{ident}><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def status_tag(status) -> str:
    if not status:
        return f'<span class="tag">{t("no proposal")}</span>'
    return f'<span class="tag {e(status)}">{glossary.mark(status)}</span>'


def json_block(obj) -> str:
    return f"<pre>{html.escape(json.dumps(obj, indent=2, sort_keys=True))}</pre>"


def _reach_cell(usable) -> str:
    return (
        t("reaches a database")
        if usable
        else f'<span class="tag">{t("no identifier a database answers to")}</span>'
    )


# ------------------------------------------------------------------ pages


def index(entries, orphan_runs) -> bytes:
    rows = []
    for entry in entries:
        approved = {a["generation"]: a for a in entry["approvals"]}
        if not entry["runs"]:
            rows.append(
                [
                    e(entry["build_id"]),
                    e(entry.get("image")),
                    e(entry.get("machine")),
                    f'<span class="tag">{t("no run on disk")}</span>',
                    "",
                    "",
                    e(entry["registration_digest"]),
                ]
            )
        for run_id in entry["runs"]:
            current = data.run(run_id)
            generation = current.generation
            mark = approved.get(generation)
            state = (
                t("approved by {who}").format(who=e(mark["approved_by"]))
                + f"<br><span class=mono>{e(mark['approved_at'])}</span>"
                if mark
                else f'<span class="tag">{t("awaiting a person")}</span>'
            )
            rows.append(
                [
                    e(entry["build_id"]),
                    e(entry.get("image")),
                    e(entry.get("machine")),
                    f'<a href="/run/{urllib.parse.quote(run_id)}/queue">'
                    f"{e(run_id)}</a>",
                    e(generation),
                    state,
                    f'<code>{e(current.manifest_digest)}</code>',
                ]
            )
    body = (
        "<p class=lede>"
        + t(
            "What is registered, and per build the generations of assessment that ran "
            "against it. Registration is the freeze: everything downstream reads the "
            "entry rather than a build directory. An approval arrives generations "
            "later and carries its own digest chain."
        )
        + "</p>"
        + table(
            [
                t("build"),
                t("image"),
                t("machine"),
                t("run"),
                glossary.mark("generation", t("generation")),
                t("approval"),
                glossary.mark("manifest digest", t("manifest digest")),
            ],
            rows,
            table_id="builds",
        )
    )
    for entry in entries:
        body += (
            f'<h2>{e(entry["build_id"])}</h2>'
            + kv(
                [
                    (t("registered at"), e(entry.get("registered_at"))),
                    (t("extracted at"), e(entry.get("extracted_at"))),
                    (
                        glossary.mark("registration digest", t("registration digest")),
                        f'<code>{e(entry["registration_digest"])}</code>',
                    ),
                    (
                        t("content digest"),
                        f'<code>{e(entry.get("content_digest"))}</code>',
                    ),
                    (
                        t("components"),
                        e(
                            ", ".join(
                                f"{k} {v}"
                                for k, v in sorted(
                                    (entry.get("components") or {}).items()
                                )
                                if isinstance(v, int)
                            )
                        )
                        + "<br><small>"
                        + e((entry.get("components") or {}).get("note"))
                        + "</small>",
                    ),
                    (
                        t("database revisions"),
                        e(entry.get("database_revisions")),
                    ),
                    (
                        glossary.mark("minimum elements", t("minimum element gaps")),
                        e(entry.get("minimum_element_gaps")),
                    ),
                ]
            )
        )
    if orphan_runs:
        body += (
            f'<h2>{t("Runs with no registered build")}</h2><p>'
            + t(
                "A run whose build is not in the registry cannot be assessed "
                "reproducibly. Nothing downstream reads it."
            )
            + "</p>"
            + table([t("run")], [[e(run_id)] for run_id in orphan_runs])
        )
    return page(t("Registered builds"), body)


def sbom(current: data.Run, purpose: str) -> bytes:
    index_document = current.normalized
    components = index_document.get("components") or []
    counts = index_document.get("component_counts") or {}
    shown = [
        component
        for component in components
        if purpose in ("all", "")
        or purpose in (component.get("purposes") or [])
    ]
    coverage = index_document.get("minimum_element_coverage") or {}
    usable = sum(1 for c in components if c.get("has_usable_identifier"))

    rows = [
        [
            e(component["name"]),
            e(component.get("versions")),
            e(component.get("purposes")),
            e(component.get("purls")),
            e(component.get("cpes")),
            e(component.get("identifier_candidates")),
            _reach_cell(component.get("has_usable_identifier")),
            e(component.get("has_license")),
            e(component.get("has_hash")),
            e(component.get("producer_hint")),
        ]
        for component in shown
    ]
    coverage_rows = [
        [
            e(element),
            e(detail.get("present")),
            e(detail.get("of")),
            e(detail.get("usable")),
            e(detail.get("value")),
            e(detail.get("note")),
        ]
        for element, detail in sorted(coverage.items())
    ]
    unknown_rows = [
        [
            e(unknown["element"]),
            e(unknown.get("components")),
            e(unknown.get("of")),
            e(unknown.get("withheld")),
            e(unknown.get("declaration")),
        ]
        for unknown in index_document.get("known_unknowns") or []
    ]

    base = f"/run/{urllib.parse.quote(current.run_id)}"
    body = (
        "<p class=lede>"
        + t(
            "The normalised component-scope view. The distributable document is linked "
            "rather than printed here; it runs to about a megabyte."
        )
        + "</p>"
        + kv(
            [
                # Read off the document, never typed: `specVersion` on its
                # CreationInfo elements is SPDX's own answer to which version this is.
                (glossary.mark("SPDX", t("format")), e(current.spdx_label)),
                (t("namespace"), f'<code>{e(current.spdx_context)}</code>'),
                (
                    t("document"),
                    f'<a href="{base}/normalized.spdx.json">'
                    + t(
                        "normalized.spdx.json</a>, a reduced subset with element ids "
                        "reused verbatim"
                    )
                    + " &middot; "
                    f'<a href="{base}/spdx-validation">'
                    + t("Validate {label}").format(label=e(current.spdx_label))
                    + "</a>",
                ),
                (t("index schema"), e(index_document.get("schema"))),
                (
                    t("selection criterion"),
                    e(index_document.get("selection_criterion")),
                ),
                (
                    t("source artefact"),
                    e((index_document.get("source") or {}).get("artefact"))
                    + f'<br><code>{e((index_document.get("source") or {}).get("sha256"))}</code>',
                ),
                (
                    t("index digest"),
                    f'<code>{e(index_document.get("content_digest"))}</code>',
                ),
                (
                    t("generation context"),
                    e(index_document.get("sbom_generation_context")),
                ),
                (t("upstream repairs"), e(index_document.get("upstream_repairs"))),
            ]
        )
        + cards(
            [
                (t("components in the index"), len(components)),
                (
                    glossary.mark("install purpose", t("shipped (install purpose)")),
                    counts.get("shipped"),
                ),
                (t("build-only"), counts.get("build_only")),
                (t("fetched source archives"), counts.get("fetched_source_archives")),
                (t("identifiers that reach a database"), usable),
            ]
        )
        + "<p class=note>"
        + e(counts.get("note"))
        + "</p>"
        + "<h2>"
        + glossary.mark(
            "minimum elements", t("Coverage against the CISA 2026 Minimum Elements")
        )
        + "</h2>"
        + "<p>"
        + t(
            "Present is not usable: an identifier that reaches no advisory database "
            "satisfies the element and answers nothing. The usable column counts the "
            "ones that can be looked up."
        )
        + "</p>"
        + table(
            [
                t("element"),
                t("present"),
                t("of"),
                t("usable"),
                t("value"),
                t("what the count means"),
            ],
            coverage_rows,
            numeric=(1, 2, 3),
        )
        + "<h2>"
        + glossary.mark("known unknown", t("Declared known unknowns"))
        + "</h2>"
        + "<p>"
        + t(
            "A known unknown is itself one of the minimum elements. None of these "
            "is filled in by inference."
        )
        + "</p>"
        + table(
            [
                t("element"),
                t("components"),
                t("of"),
                t("withheld"),
                t("declaration"),
            ],
            unknown_rows,
            numeric=(1, 2),
        )
        + f'<h2>{t("Components")}</h2>'
        + "<p>"
        + t("Showing {what} ({shown} of {total}). ").format(
            what=e(purpose or t("all")), shown=len(shown), total=len(components)
        )
        + " ".join(
            f'<a href="{base}/sbom{q(purpose=option)}">{e(option)}</a>'
            for option in ("install", "source", "specification", "all")
        )
        + "</p>"
        + table(
            [
                t("component"),
                t("version"),
                glossary.mark("install purpose", t("purposes")),
                glossary.mark("purl"),
                glossary.mark("CPE", t("cpe")),
                t("candidates"),
                t("identifier reach"),
                t("licence"),
                t("hash"),
                t("producer hint"),
            ],
            rows,
            table_id="components",
            numeric=(5,),
        )
    )
    return page(t("Browse {label}").format(label=current.spdx_label), body, current)


def vex(current: data.Run, status: str) -> bytes:
    document = current.openvex
    statements = document.get("statements") or []
    tally: dict[str, int] = {}
    for statement in statements:
        tally[statement["status"]] = tally.get(statement["status"], 0) + 1

    wanted = set(tally) if status == "all" else set(filter(None, status.split(",")))
    shown = [s for s in statements if s["status"] in wanted]

    check = current.openvex_check
    base = f"/run/{urllib.parse.quote(current.run_id)}"
    rows = [
        [
            e(statement["vulnerability"]["name"]),
            status_tag(statement["status"]),
            glossary.mark(statement.get("justification") or "")
            if statement.get("justification")
            else e(None),
            e([product.get("@id") for product in statement.get("products") or []]),
            e(statement.get("status_notes")),
            e(statement.get("action_statement")),
        ]
        for statement in shown
    ]

    body = (
        "<p class=lede>"
        + t(
            "Our statements, restated as OpenVEX. The primary VEX the build produced "
            "is unmodified, and it is the authority for anything not restated here."
        )
        + "</p>"
        + kv(
            [
                # The format and its version, read off the document: `@context` names
                # the OpenVEX namespace and its version is the last segment of it.
                (glossary.mark("OpenVEX", t("format")), e(current.openvex_label)),
                (t("namespace"), f'<code>{e(document.get("@context"))}</code>'),
                (t("document id"), f'<code>{e(document.get("@id"))}</code>'),
                (t("document version"), e(document.get("version"))),
                (t("author"), e(document.get("author"))),
                (t("timestamp"), e(document.get("timestamp"))),
                (t("tooling"), e(document.get("tooling"))),
                (
                    t("bytes"),
                    f'<a href="{base}/openvex.json">openvex.json</a> &middot; '
                    f'<code>{e((check.get("document") or {}).get("sha256"))}</code>',
                ),
                (
                    glossary.mark("overlay", t("overlay digest")),
                    f'<code>{e(current.overlay.get("content_digest"))}</code>',
                ),
            ]
        )
        + cards([(glossary.mark(name), count) for name, count in sorted(tally.items())])
        + "<p class=note>"
        + t(
            "Conformance, whether a reference parser loaded the document, and what a "
            "consumer could act on are three separate questions. They have their own "
            "page: "
        )
        + f'<a href="{base}/vex-conformance">'
        + t("Conformance Check {label}").format(label=e(current.openvex_label))
        + "</a>.</p>"
        + f'<h2>{t("Statements")}</h2>'
        + "<p>"
        + t("Showing {what} ({shown} of {total}). ").format(
            what=e(", ".join(sorted(wanted)) or t("nothing")),
            shown=len(shown),
            total=len(statements),
        )
        + " ".join(
            f'<a href="{base}/vex{q(status=option)}">{e(option)}</a>'
            for option in (
                "not_affected",
                "under_investigation",
                "affected",
                "not_affected,under_investigation",
                "all",
            )
        )
        + "</p>"
        + table(
            [
                t("vulnerability"),
                t("status"),
                glossary.mark("justification"),
                t("products"),
                t("status notes"),
                t("action statement"),
            ],
            rows,
            table_id="statements",
        )
    )
    return page(t("Browse {label}").format(label=current.openvex_label), body, current)


def vex_conformance(current: data.Run) -> bytes:
    """Three claims about one document, and the navigation says so before the detail.

    Kept apart the way tools.spdx.org keeps Validate and Conformance Check apart.
    Ours is a conformance verdict, `vexctl`'s is that a parser loaded the document,
    and a consumer's is what it could act on today against an unpinned database. Each
    heading carries its own guarantee, and none of the three is restated in the
    others' words.
    """
    check = current.openvex_check
    consumer = current.openvex_consumer
    reference = check.get("reference") or {}
    observed = consumer.get("observed") or {}
    predicted = consumer.get("predicted") or {}
    base = f"/run/{urllib.parse.quote(current.run_id)}"

    body = (
        "<p class=lede>"
        + t(
            "Three checks over one {label} document, and each makes a different claim. "
            "Reading any of them as \"valid\" overstates it."
        ).format(label=e(current.openvex_label))
        + "</p>"
        + kv(
            [
                (t("document"), f'<a href="{base}/openvex.json">openvex.json</a>'),
                (glossary.mark("OpenVEX", t("format")), e(current.openvex_label)),
                (
                    t("namespace"),
                    f'<code>{e(current.openvex.get("@context"))}</code>',
                ),
                (
                    "sha256",
                    f'<code>{e((check.get("document") or {}).get("sha256"))}</code>',
                ),
            ]
        )
        + f'<h2>{t("Three checks, three different claims")}</h2>'
        + "<h3>"
        + glossary.mark("conformance", t("Ours: conformance"))
        + "</h3>"
        + kv(
            [
                (t("conformant"), e((check.get("structural") or {}).get("conformant"))),
                (
                    t("problems"),
                    e((check.get("structural") or {}).get("problems") or []),
                ),
            ]
        )
        + "<p class=note>"
        + t(
            "Complete and uncorroborated: our reading of the specification, checked by "
            "us."
        )
        + "</p>"
        + f'<h3>{t("openvex/vexctl: that a consumer could load it")}</h3>'
        + kv(
            [
                (
                    t("tool"),
                    e(reference.get("tool")) + " " + e(reference.get("version")),
                ),
                (t("invocation"), f'<code>{e(reference.get("invocation"))}</code>'),
                (t("exit status"), e(reference.get("exit_status"))),
                (t("what it establishes"), e(reference.get("detail"))),
                (t("binary"), f'<code>{e(reference.get("binary_sha256"))}</code>'),
            ]
        )
        + f'<h3>{t("A consumer: what it could act on")}</h3>'
        + kv(
            [
                (
                    t("tool"),
                    e(observed.get("tool")) + " " + e(observed.get("version")),
                ),
                (t("guarantee"), e(observed.get("guarantee"))),
                (t("what that means"), e(observed.get("guarantee_note"))),
                (t("scan matches"), e(observed.get("matches"))),
                (t("filtered"), e(observed.get("filtered"))),
                (
                    t("statements that could filter"),
                    e(predicted.get("statements_that_could_filter")),
                ),
                (
                    t("matches a consumer could filter"),
                    e(predicted.get("matches_a_consumer_could_filter")),
                ),
                (t("why that number"), e(predicted.get("why_zero"))),
                (
                    t("matches a consumer could augment"),
                    e(predicted.get("matches_a_consumer_could_augment")),
                ),
                (t("why that number"), e(predicted.get("why_no_augment"))),
                (t("prediction holds"), e(consumer.get("prediction_holds"))),
            ]
        )
    )
    return page(
        t("Conformance Check {label}").format(label=current.openvex_label),
        body,
        current,
    )


def spdx_validation(current: data.Run) -> bytes:
    """An SPDX implementation's verdict, kept separate from our own reading of it.

    `tools/sbom/normalize.py` validates its own output and `tools/sbom/spdx_validate.py`
    asks spdx/tools-java the same question, because our checks are our reading of the
    specification and a validator is supposed to be independent of that. This page is
    the second one, which is why it is its own function rather than a row on the
    browse page.
    """
    verdict = current.spdx_validation
    validator = verdict.get("validator") or {}
    document = verdict.get("document") or {}
    base = f"/run/{urllib.parse.quote(current.run_id)}"

    if not verdict:
        body = '<div class="note refused">' + t(
            "This run has no <code>spdx-validation.json</code>. The jar is a pinned "
            "input and a missing verdict is a failure rather than a skip, so a run "
            "without one has not reached registration."
        ) + "</div>"
        return page(
            t("Validate {label}").format(label=current.spdx_label), body, current
        )

    body = (
        "<p class=lede>"
        + t(
            "spdx/tools-java's verdict on the reduced document, taken before "
            "registration so an invalid document cannot become a registered one. The "
            "answer is an SPDX implementation's, not ours."
        )
        + "</p>"
        + '<div class="note '
        + ("ok" if verdict.get("valid") else "refused")
        + '"><b>'
        + (t("valid") if verdict.get("valid") else t("not valid"))
        + t(
            "</b> against {label}, by an implementation this repository did not "
            "write."
        ).format(label=e(current.spdx_label))
        + "</div>"
        + kv(
            [
                (glossary.mark("SPDX", t("format")), e(current.spdx_label)),
                (
                    t("version, as the document states it"),
                    e(current.spdx_version),
                ),
                (t("namespace"), f'<code>{e(current.spdx_context)}</code>'),
                (
                    t("document"),
                    f'<a href="{base}/normalized.spdx.json">'
                    + e(document.get("path"))
                    + "</a> &middot; "
                    + e(document.get("bytes"))
                    + " bytes",
                ),
                ("sha256", f'<code>{e(document.get("sha256"))}</code>'),
                (t("tool"), e(validator.get("tool"))),
                (t("tool version"), e(validator.get("version"))),
                (t("invocation"), f'<code>{e(validator.get("invocation"))}</code>'),
                (t("jar"), f'<code>{e(validator.get("jar_sha256"))}</code>'),
                (t("exit status"), e(verdict.get("exit_status"))),
            ]
        )
        + "<p class=note>"
        + t(
            "The jar is pinned by digest, so \"the same validator\" is still checkable a "
            "year from now. Our own checks - references resolve, every Element carries "
            "a creationInfo, no id was minted - run inside "
            "<code>tools/sbom/normalize.py</code> and are a separate claim."
        )
        + "</p>"
    )
    return page(t("Validate {label}").format(label=current.spdx_label), body, current)


def compare_page(current: data.Run, pairs: dict, chosen: str, result: dict | None) -> bytes:
    """The comparisons `tools/sbom/compare.py` can answer for this run."""
    base = f"/run/{urllib.parse.quote(current.run_id)}"
    title = t("Compare {label} &middot; overlay").format(label=current.spdx_label)
    body = (
        "<p class=lede>"
        + t(
            "Two documents, compared by <code>tools/sbom/compare.py</code>, which sets "
            "the wall-clock fields aside and prints which ones it set aside. The "
            "comparison is per element id, so a different ordering of the same "
            "elements is not a difference."
        )
        + "</p>"
    )
    if not pairs:
        return page(
            title,
            body
            + '<div class="note">'
            + t(
                "Nothing to compare: this build has no registered copy of its "
                "normalised artefacts and no second generation."
            )
            + "</div>",
            current,
        )

    rows = []
    for name, pair in pairs.items():
        rows.append(
            [
                f'<a href="{base}/compare{q(pair=name)}">{e(pair["left_label"])}<br>'
                f'vs {e(pair["right_label"])}</a>',
                pair["question"],
                pair["expectation"],
            ]
        )
    body += table(
        [t("documents"), t("the question it answers"), t("what to expect")], rows
    )

    if chosen and chosen not in pairs:
        body += (
            '<div class="note refused">'
            + t("{name} is not a comparison this run offers.").format(name=e(chosen))
            + "</div>"
        )
    elif result:
        pair = pairs[chosen]
        body += (
            f"<h2>{e(pair['left_label'])} vs {e(pair['right_label'])}</h2>"
            + f'<div class="note {"ok" if result["equivalent"] else "refused"}"><b>'
            + e(result["verdict"])
            + f"</b><br><code>{e(result['command'])}</code> exited "
            + e(result["status"])
            + "</div>"
            + "<pre>"
            + html.escape(
                (result["stdout"] + result["stderr"]).strip() or t("(silent)")
            )
            + "</pre>"
        )
    return page(title, body, current)


def _severity_cells(current: data.Run, record: dict) -> list[str]:
    score = record.get("score") or {}
    severity = current.severity_of(record.get("cve") or "")
    return [
        e(severity.get("cvss_base")),
        e(severity.get("epss")),
        t("listed") if severity.get("kev") else t("not listed"),
        (
            '<span class="tag under_investigation">'
            + t("incomplete: {signals}").format(
                signals=e(", ".join(score.get("priority_unknown_signals") or []))
            )
            + "</span>"
            if score.get("priority_incomplete")
            else t("complete")
        ),
        e(round(score.get("priority_score") or 0.0, 4)),
        e(round(score.get("applicability_score") or 0.0, 4)),
    ]


def queue(current: data.Run, result: dict | None = None) -> bytes:
    counts = current.queue_counts
    base = f"/run/{urllib.parse.quote(current.run_id)}"
    rows = []
    for record in current.queue:
        component = record["component"]["name"]
        cve = record.get("cve") or ""
        rows.append(
            [
                f'<a href="{base}/record/{urllib.parse.quote(component)}/'
                f'{urllib.parse.quote(cve)}">{e(cve)}</a>',
                e(component),
                e((record.get("routing") or {}).get("layer")),
                "<ul class=tight>"
                + "".join(
                    f"<li>{t(data.QUEUE_REASONS[key])}</li>"
                    for key in record["queue_reasons"]
                )
                + "</ul>",
                status_tag((record.get("proposal") or {}).get("status")),
                e((record.get("upstream") or {}).get("status"))
                + "<br><small>"
                + e((record.get("upstream") or {}).get("reason_class"))
                + "</small>",
                *_severity_cells(current, record),
            ]
        )

    body = (
        "<p class=lede>"
        + t(
            "The records that need a person. Three named reasons put a record here, "
            "and a record may carry more than one, so the queue is their union."
        )
        + "</p>"
        + cards(
            [
                (t("in the queue"), counts["union"]),
                (glossary.mark("layer", t("routed to L4")), counts["routed_to_L4"]),
                (
                    glossary.mark("under_investigation", t("proposed under_investigation")),
                    counts["under_investigation"],
                ),
                (
                    glossary.mark("not_affected", t("proposed not_affected")),
                    counts["toward_not_affected"],
                ),
                (t("need nobody"), counts["needs_nobody"]),
            ]
        )
        + "<p class=note>"
        + t(
            "The denominator for every count above is the {n} records in this run's "
            "<code>scored.jsonl</code>. The three reason counts overlap and do not "
            "sum to the union."
        ).format(n=e(current.record_count))
        + "</p>"
        + _approval_section(current, result)
        + table(
            [
                t("CVE"),
                t("component"),
                glossary.mark("layer"),
                t("why it needs a person"),
                t("proposal"),
                glossary.mark("entry state", t("upstream")),
                glossary.mark("CVSS"),
                glossary.mark("EPSS"),
                glossary.mark("KEV"),
                t("priority"),
                glossary.mark("priority score", t("priority score")),
                glossary.mark("applicability score", t("applicability")),
            ],
            rows,
            table_id="queue",
            numeric=(6, 7, 10, 11),
        )
    )
    return page(t("Triage queue"), body, current)


def _steps_report(steps) -> str:
    """What each program was and what it said, for either write path.

    The output is not translated: it is a program's stdout, and a page that paraphrased it
    would be showing a reviewer something other than what ran.
    """
    return "".join(
        f"<details><summary><code>{e(step['command'])}</code> exited "
        f"{e(step['status'])}</summary><pre>"
        + html.escape((step["stdout"] + step["stderr"]).strip() or t("(silent)"))
        + "</pre></details>"
        for step in steps
    )


def _approval_section(current: data.Run, result: dict | None) -> str:
    """The approve control, or the reason there is not one.

    The asymmetry of invariant 3 is what decides which. A statement that raises the
    stated risk needs nobody, so no control appears for it. A statement moving toward
    `not_affected` needs one, and only the ones `tools/aaa/overlay.py` accepted are
    offered - the rest are shown with what is missing and no button, because a button
    that led to a refusal would be an interface making a promise the writer breaks.
    """
    out = ""
    if result:
        css = "ok" if result["approved"] else "refused"
        heading = (
            t("Approved. Three programs ran, in the order the merge workflow runs them.")
            if result["approved"]
            else t("Refused.")
        )
        out += f'<div class="note {css}"><b>{heading}</b>'
        if result["why"]:
            out += f"<pre>{html.escape(result['why'])}</pre>"
        out += _steps_report(result["steps"]) + "</div>"

    already = current.approval
    if already:
        return out + (
            '<div class="note">'
            + t(
                "Generation {generation} was approved by <b>{who}</b> at {when}, "
                "document <code>{digest}</code>. An approved generation is immutable "
                "(invariant 7); a better derivation reaches the registry as the next "
                "generation. Nothing to approve here."
            ).format(
                generation=e(already["generation"]),
                who=e(already["approved_by"]),
                when=e(already["approved_at"]),
                digest=e(already["document_sha256"]),
            )
            + "<br>"
            + t(
                "If that approval came from the GitHub review path, this repository is "
                "using that surface. A repository uses one or the other."
            )
            + "</div>"
        )

    accepted = sorted(current.delta_keys)
    rejected = sorted(current.rejected_not_affected.items())
    if rejected:
        out += (
            f'<div class="note refused"><b>{t("Not approvable, and not offered.")}</b> '
            + t(
                "<code>tools/aaa/overlay.py</code> drops these at write time, so they "
                "are not in the document:"
            )
            + "<ul class=tight>"
            + "".join(
                f"<li>{e(item['cve'])} on {e(item['component'])}: "
                f"{e(item['why'])}</li>"
                for _, item in rejected
            )
            + "</ul></div>"
        )
    if not accepted:
        return out + (
            '<div class="note">'
            + t(
                "Nothing in this generation's delta moves toward "
                "<code>not_affected</code>, so there is nothing for a person to "
                "approve. Statements that raise the stated risk - "
                "<code>affected</code>, <code>under_investigation</code> - are written "
                "without approval (invariant 3)."
            )
            + "</div>"
        )

    fields = "".join(
        f'<label><input type="checkbox" name="statement" checked '
        f'value="{e(component)}|{e(cve)}"> {e(cve)} on {e(component)}</label><br>'
        for component, cve in accepted
    )
    return out + (
        f'<form class="approve" method="post" '
        f'action="/run/{urllib.parse.quote(current.run_id)}/approve">'
        + "<h2>"
        + t("Approve generation {generation}").format(
            generation=e(current.generation)
        )
        + "</h2><p>"
        + t(
            "These statements move toward <code>not_affected</code>. Each carries a "
            "justification from the vocabulary and the full evidence set "
            "<code>policy/evidence-requirements.yaml</code> lists for it; open the "
            "record to read the evidence before approving. "
            "<code>tools/aaa/record_approval.py</code> reads what gets recorded from "
            "the delta, and the boxes below are checked against it."
        )
        + "</p>"
        + fields
        + "<p><label>"
        + t("Approved by ")
        + '<input name="approved_by" required '
        f'placeholder="{t("your name, as you wish to be recorded")}"></label></p>'
        f'<p><button type="submit">{t("Approve, and run the three programs")}'
        "</button></p>"
        "<p><small>"
        + t(
            "This writes nothing in place. It runs "
            "<code>tools.aaa.record_approval</code>, then "
            "<code>tools.aaa.regress record</code>, then "
            "<code>scripts/register-vex.sh</code>, which is what "
            "<code>review-merge.yml</code> runs on a merge."
        )
        + "</small></p></form>"
    )


def _to_check(l3: dict) -> str:
    """What a person has to establish, and who supplies it.

    The model produces this and the reviewer never saw it. Two of the three ids
    `vulnerableCodeNotInExecutePath` requires cannot be settled from an image at all -
    showing that code is never reached is not a search anyone can run - so the useful
    output is the question and its owner, not a score.
    """
    accepted = l3.get("accepted") or {}
    declined = l3.get("declined") or {}
    if not accepted and not declined:
        return ""

    rows = []
    if accepted:
        if accepted.get("contradicting_the_justification"):
            rows.append(
                (
                    t("refused by evidence"),
                    e(", ".join(accepted["contradicting_the_justification"]))
                    + " — "
                    + e(t("the code is reached, so this justification does not apply")),
                )
            )
        if accepted.get("waiting_on_a_person"):
            rows.append(
                (
                    t("only a person can settle"),
                    "<ul class=tight>"
                    + "".join(
                        f"<li>{glossary.mark(name)}</li>"
                        for name in accepted["waiting_on_a_person"]
                    )
                    + "</ul>",
                )
            )
        if accepted.get("confirmed_without_a_citation_that_replays"):
            rows.append(
                (
                    t("confirmed without a citation that re-runs"),
                    e(", ".join(accepted["confirmed_without_a_citation_that_replays"]))
                    + " — "
                    + e(t("counted toward nothing")),
                )
            )
        if accepted.get("decision_needed_from"):
            rows.append((t("decision needed from"), e(accepted["decision_needed_from"])))
        if accepted.get("evidence_score"):
            rows.append((t("evidence, recounted"), e(accepted["evidence_score"])))
    if declined:
        rows.append(
            (
                t("the model declined"),
                e(t("no justification in the vocabulary fits this record")),
            )
        )
        if declined.get("missing_and_who_supplies_it"):
            rows.append(
                (t("what is missing"), e(declined["missing_and_who_supplies_it"]))
            )
    if not rows:
        return ""
    return "<h2>" + t("What has to be checked, and by whom") + "</h2>" + kv(rows)


def _correction_section(current: data.Run, item: dict, result: dict | None) -> str:
    """The control for disagreeing, which is not a control for editing.

    A reviewer who thinks this record is wrong does not change its status: that would be an
    edit, and an edited verdict is not re-derivable. The correction names what produced it,
    the named artefact gets a new digest, and the next generation is the answer (invariant
    7). So the form offers the improvement targets `policy/triage-policy.yaml` lists and
    nothing else.
    """
    cve = item.get("cve") or ""
    component = item["component"]["name"]
    out = ""
    if result:
        if not result["routed"]:
            css, heading = "refused", t("Not routed.")
        elif result["applied"]:
            css, heading = "ok", t("Routed, and the named artefact changed.")
        else:
            css, heading = "", t("Routed. Nothing was applied, which is an answer.")
        out += f'<div class="note {css}"><b>{heading}</b>'
        if result["why"]:
            out += f"<pre>{html.escape(result['why'])}</pre>"
        if result["routed"] and not result["applied"] and not result["why"]:
            out += "<p>" + t(
                "The request is recorded with the digest of the instructions it "
                "complains about. Rewriting a Skill's instructions is inference rather "
                "than substitution, so it takes a reviewed commit; a correction that "
                "belongs upstream takes a recipe patch. Either way a new generation "
                "follows the change, not this page."
            ) + "</p>"
        out += _steps_report(result["steps"]) + "</div>"

    conventions = "".join(
        f"<li><code>{e(target)}</code> — <code>{e(correct.CONVENTIONS.get(target, ''))}</code></li>"
        for target in correct.targets()
    )
    options = "".join(
        f'<option value="{e(target)}">{e(target)}</option>' for target in correct.targets()
    )
    return out + (
        f'<form class="correct" method="post" '
        f'action="/run/{urllib.parse.quote(current.run_id)}/correct">'
        + f'<h2>{t("This verdict is wrong")}</h2>'
        + "<p>"
        + t(
            "Name what produced it. Nothing on this record is edited: the artefact you "
            "name gets a new digest, which makes a new manifest and a new generation. "
            "This is the same routing an <code>improve:</code> comment takes on the "
            "GitHub review path, through the same programs."
        )
        + f"</p><ul class=tight>{conventions}</ul>"
        + f'<input type="hidden" name="component" value="{e(component)}">'
        + f'<input type="hidden" name="cve" value="{e(cve)}">'
        + "<p><label>"
        + t("Target ")
        + f'<select name="target">{options}</select></label></p>'
        + "<p><label>"
        + t("Detail ")
        + f'<input name="detail" size="72" required placeholder="{t("as the convention above")}">'
        + "</label></p>"
        + "<p><label>"
        + t("Reviewed by ")
        + f'<input name="by" required placeholder="{t("your name, as you wish to be recorded")}">'
        + "</label></p>"
        + f'<p><button type="submit">{t("Route this correction")}</button></p>'
        + "<p><small>"
        + t(
            "This runs <code>scripts/classify-improvement.sh</code>, then the script for "
            "the target, then <code>scripts/skill-regression.sh</code>, which is what "
            "<code>skill-update.yml</code> runs on an <code>improve:</code> comment. It "
            "does not open a pull request: on this surface <code>git diff</code> is the "
            "review."
        )
        + "</small></p></form>"
    )


def _findings_section(current: data.Run, item: dict, result: dict | None) -> str:
    """What people established about this record, and the control for adding to it.

    Two of the three justifications policy marks `decidable_by: human` require statements
    no machine can make. This is where they are made, and nothing here moves a status: the
    manifest pins `corpus/findings/`, so a finding recorded now changes the next
    generation's inputs and the proposal is re-derived there (invariant 7).
    """
    component = item["component"]["name"]
    cve = item.get("cve") or ""
    out = f'<h2>{t("What a person established")}</h2>'

    if result:
        css = "ok" if result["recorded"] else "refused"
        heading = (
            t("Recorded. It is an input, so the next generation reads it.")
            if result["recorded"]
            else t("Not recorded.")
        )
        out += f'<div class="note {css}"><b>{heading}</b>'
        if result["why"]:
            out += f"<pre>{html.escape(result['why'])}</pre>"
        out += _steps_report(result["steps"]) + "</div>"

    # What this run derived from the findings, if it was derived after they were recorded.
    for claim in (item.get("human_findings") or {}).get("claims") or []:
        state = (
            t("refused by a contradiction")
            if claim["refused"]
            else t("complete") if claim["complete"] else t("incomplete")
        )
        out += (
            f'<div class="note{" refused" if claim["refused"] else ""}">'
            + f"<b>{e(claim['for_justification'])}</b> — {state}"
            + kv(
                [
                    (t("confirmed"), ", ".join(e(name) for name in claim["confirmed"]) or e(None)),
                    (t("still missing"),
                     ", ".join(e(name) for name in claim["still_missing"]) or e(None)),
                    (t("waiting on a person"),
                     ", ".join(e(name) for name in claim["waiting_on_a_person"]) or e(None)),
                    (t("contradicting it"),
                     ", ".join(e(name) for name in claim["contradicting_the_justification"])
                     or e(None)),
                    (t("stated against another build"),
                     ", ".join(e(name) for name in claim["stated_against_another_build"])
                     or e(None)),
                ]
            )
            + "</div>"
        )
        if claim["contradicted_by_the_bundle"]:
            out += (
                '<div class="note refused">'
                + t(
                    "The bundle contradicts it. A component that ships a service unit is "
                    "started, so its code cannot be said never to be reached - whoever "
                    "states otherwise. A refusal needs no approval (invariant 3)."
                )
                + "<ul class=tight>"
                + "".join(
                    f"<li>{e(entry['id'])}: "
                    + ", ".join(f"<code>{e(unit)}</code>" for unit in entry["service_units"])
                    + "</li>"
                    for entry in claim["contradicted_by_the_bundle"]
                )
                + "</ul></div>"
            )

    recorded = current.findings_of(component, cve)
    if recorded:
        out += table(
            [t("evidence id"), t("for"), t("direction"), t("statement"), t("looked at"),
             t("by"), t("at")],
            [
                [
                    e(finding.get("evidence_id")),
                    e(finding.get("for_justification")),
                    t("supports") if finding.get("confirmed") else t("contradicts"),
                    e(finding.get("statement")),
                    e(finding.get("looked_at")),
                    e(finding.get("by")),
                    e(finding.get("at")),
                ]
                for finding in recorded
            ],
        )
        out += (
            "<p><small>"
            + t(
                "Read from <code>corpus/findings/</code>, which is durable: a statement "
                "about the product outlives one advisory snapshot. The newest statement "
                "about an evidence id is the one in force, and an earlier one stays as the "
                "record of what was thought before."
            )
            + "</small></p>"
        )
    else:
        out += (
            "<p>"
            + t("Nothing has been established about this record by a person yet.")
            + "</p>"
        )

    options = "".join(
        f'<option value="{e(justification)}|{e(evidence_id)}">{e(justification)} · '
        f"{e(evidence_id)}</option>"
        for justification, evidence_id in finding_module.pairs()
    )
    return out + (
        f'<form class="finding" method="post" '
        f'action="/run/{urllib.parse.quote(current.run_id)}/finding">'
        + f'<h3>{t("Record what you established")}</h3>'
        + "<p>"
        + t(
            "Only the evidence ids <code>policy/evidence-requirements.yaml</code> marks "
            "<code>satisfied_by: human_statement</code> are offered: an id settled by a "
            "read cannot be settled by a sentence. This records a statement and moves no "
            "status — the next generation re-derives the proposal with it."
        )
        + "</p>"
        + f'<input type="hidden" name="component" value="{e(component)}">'
        + f'<input type="hidden" name="cve" value="{e(cve)}">'
        + "<p><label>"
        + t("Claim and evidence ")
        + f'<select name="pair">{options}</select></label></p>'
        + "<p><label>"
        + t("Direction ")
        + '<select name="confirmed">'
        + f'<option value="true">{t("supports the justification")}</option>'
        + f'<option value="false">{t("contradicts it")}</option>'
        + "</select></label></p>"
        + "<p><label>"
        + t("What you established ")
        + f'<input name="statement" size="72" required '
        f'placeholder="{t("in your own words")}"></label></p>'
        + "<p><label>"
        + t("Where you looked ")
        + f'<input name="looked_at" size="72" '
        f'placeholder="{t("the artefacts, files or documents consulted")}"></label></p>'
        + "<p><label>"
        + t("Established by ")
        + f'<input name="by" required '
        f'placeholder="{t("your name, as you wish to be recorded")}"></label></p>'
        + f'<p><button type="submit">{t("Record this finding")}</button></p>'
        + "<p><small>"
        + t(
            "This runs <code>tools.aaa.record_finding</code>, which writes one statement "
            "into <code>corpus/findings/</code>. The manifest pins that directory, so the "
            "finding is what makes the next generation different."
        )
        + "</small></p></form>"
    )


def generations(current: data.Run) -> bytes:
    """What this generation moved, statement by statement.

    Read from `runs/<id>/delta/`, which `tools/aaa/overlay.py` wrote when it compared this
    overlay with the previous one. Not recomputed here: the delta is what the document says
    changed, and a second comparison could disagree with the one a reviewer approves.
    """
    base = f"/run/{urllib.parse.quote(current.run_id)}"
    entries = current.delta
    previous = (current.manifest.get("previous_overlay") or {}).get("generation")
    counts = collections.Counter(entry["change"] for entry in entries)

    rows = []
    for entry in sorted(
        entries,
        key=lambda entry: (
            entry["change"],
            entry["statement"]["vulnerability"]["name"],
        ),
    ):
        statement = entry["statement"]
        cve = statement["vulnerability"]["name"]
        component = (statement["products"][0]["@id"].split("/", 1)[-1]
                     if statement.get("products") else "")
        aaa = statement.get("aaa") or {}
        was = entry.get("from") or {}
        score = aaa.get("evidence_score") or {}
        rows.append(
            [
                e(entry["change"]),
                f'<a href="{base}/record/{urllib.parse.quote(component)}/'
                f'{urllib.parse.quote(cve)}">{e(cve)}</a>',
                e(component),
                (status_tag(was.get("status")) + " → " if was else "")
                + status_tag(statement.get("status")),
                (glossary.mark(was["justification"]) + " → "
                 if was.get("justification") else "")
                + (glossary.mark(statement["justification"])
                   if statement.get("justification") else e(None)),
                e(aaa.get("proposed_by")),
                f"{e(score.get('confirmed'))}/{e(score.get('required'))}" if score else e(None),
            ]
        )

    by_a_person = [
        row for row, entry in zip(rows, entries)
        if "person" in ((entry["statement"].get("aaa") or {}).get("proposed_by") or "")
    ]
    body = (
        f'<h1>{t("What this generation moved")}</h1>'
        + cards(
            [
                (t("generation"), e(current.generation)),
                (t("compared with"), e(previous) if previous else t("nothing: the first")),
                (t("added"), counts.get("added", 0)),
                (t("changed"), counts.get("changed", 0)),
                (t("withdrawn"), counts.get("withdrawn", 0)),
            ]
        )
        + "<p>"
        + t(
            "A generation is a re-derivation, not an edit: every statement here was "
            "produced again from the inputs the manifest pins, and a difference means one "
            "of those inputs changed. <code>added</code> and <code>changed</code> come "
            "from this generation's overlay; <code>withdrawn</code> is a statement the "
            "previous overlay carried and this one does not, which is what happens when "
            "the evidence stopped supporting it."
        )
        + "</p>"
        + (
            "<p>"
            + t(
                "{n} of these came from a person's findings rather than from a program, "
                "which is what <code>proposed_by</code> says."
            ).format(n=len(by_a_person))
            + "</p>"
            if by_a_person
            else ""
        )
        + (
            table(
                [t("change"), "CVE", t("component"), t("status"),
                 glossary.mark("justification"), t("proposed by"), t("evidence")],
                rows,
            )
            if rows
            else '<div class="note">'
            + t(
                "Nothing moved. Either this is the first generation and there is nothing "
                "to compare with, or the inputs that changed did not change a statement - "
                "which is the answer a run gives when advisory data advanced and no verdict "
                "depended on what moved."
            )
            + "</div>"
        )
        + f'<p><a href="{base}/compare">'
        + t("Compare the documents themselves")
        + "</a> — "
        + t(
            "this page is statement by statement; that one is document against document, "
            "through <code>tools/sbom/compare.py</code>."
        )
        + "</p>"
    )
    return page(t("What this generation moved"), body, current)


def record(current: data.Run, item: dict, correction: dict | None = None,
           finding: dict | None = None) -> bytes:
    cve = item.get("cve") or ""
    component = item["component"]["name"]
    proposal = item.get("proposal") or {}
    routing = item.get("routing") or {}
    crosscheck = item.get("crosscheck") or {}
    score = item.get("score") or {}
    upstream = item.get("upstream") or {}
    files = current.affected_files_of(cve)
    severity = current.severity_of(cve)
    l3 = current.justification_proposals.get(cve) or {}

    checks = table(
        [t("condition"), t("result"), t("detail")],
        [
            [e(check["id"]), e(check["result"]), e(check.get("detail"))]
            for check in item.get("checks") or []
        ]
        or [[t("<i>no gate condition was recorded for this record</i>"), "", ""]],
    )

    vector = table(
        [t("signal"), t("group"), t("value"), t("basis")],
        [
            [e(name), e(detail.get("group")), e(detail.get("value")), e(detail.get("basis"))]
            for name, detail in sorted((score.get("vector") or {}).items())
        ],
        numeric=(2,),
    )

    absent = []
    for group, detail in sorted((score.get("detail") or {}).items()):
        absent.append(
            t(
                "<li><b>{group}</b>: coverage {coverage}, used {used}, absent "
                "{absent}</li>"
            ).format(
                group=e(group),
                coverage=e(detail.get("evidence_coverage")),
                used=e(", ".join(detail.get("signals_used") or []) or t("none")),
                absent=e(", ".join(detail.get("signals_absent") or []) or t("none")),
            )
        )

    requirement = data.justification_requirement(proposal.get("justification"))
    rejected = current.rejected_not_affected.get((component, cve))
    asymmetry = _asymmetry(proposal, requirement, rejected, item)

    body = (
        "<p class=lede>"
        + t(
            "Everything accumulated about this record, so that deciding does not mean "
            "opening files."
        )
        + "</p>"
        + kv(
            [
                (t("CVE"), e(cve)),
                (t("component"), e(component)),
                (glossary.mark("entry state", t("entry state")), e(item.get("entry_state"))),
                (
                    t("why it needs a person"),
                    "<ul class=tight>"
                    + "".join(
                        f"<li>{t(data.QUEUE_REASONS[key])}</li>"
                        for key in item.get("queue_reasons") or []
                    )
                    + "</ul>",
                ),
                (t("decision slot"), e(item.get("decision"))),
            ]
        )
        + f'<h2>{t("Proposal")}</h2>'
        + kv(
            [
                (t("status"), status_tag(proposal.get("status"))),
                (
                    glossary.mark("justification"),
                    glossary.mark(proposal.get("justification") or "")
                    if proposal.get("justification")
                    else e(None),
                ),
                (t("reason"), e(proposal.get("reason"))),
                (t("proposed by"), e(proposal.get("proposed_by"))),
                (t("requires a human"), e(proposal.get("requires_human"))),
                (t("evidence score"), e(proposal.get("evidence_score"))),
                (
                    t("evidence"),
                    "<ul class=tight>"
                    + "".join(
                        f"<li>{e(line)}</li>" for line in proposal.get("evidence") or []
                    )
                    + "</ul>",
                ),
                (
                    t("affected files source"),
                    e(proposal.get("affected_files_source")),
                ),
            ]
        )
        + asymmetry
        + _to_check(l3)
        + "<h2>"
        + glossary.mark("gate", t("Gate conditions"))
        + "</h2>"
        + checks
        + "<h2>"
        + glossary.mark("crosscheck", t("Crosscheck against the secondary scanner"))
        + "</h2>"
        + kv(
            [
                (t("label"), e(crosscheck.get("label"))),
                (t("why"), e(crosscheck.get("detail"))),
                (t("matched through"), e(crosscheck.get("matched_through"))),
                (t("evidence confidence"), e(crosscheck.get("evidence_confidence"))),
            ]
        )
        + f'<h2>{t("Affected files")}</h2>'
        + kv(
            [
                (t("files"), e(files["files"])),
                (t("provenance"), e(files["provenance"])),
                (t("strength"), e(files["strength"])),
                (t("note"), e(files["note"])),
            ]
        )
        + "<p class=note>"
        + t(
            "Two questions, two sources. The evidence bundle says whether a path "
            "exists upstream; the compiled-sources index says whether it was compiled. "
            "Only \"exists but was not compiled\" is evidence."
        )
        + "</p>"
        + f'<h2>{t("Severity, from the frozen snapshot")}</h2>'
        + kv(
            [
                (glossary.mark("CVSS", t("CVSS base")), e(severity.get("cvss_base"))),
                (t("CVSS vector"), e(severity.get("cvss_vector"))),
                (glossary.mark("EPSS"), e(severity.get("epss"))),
                (
                    glossary.mark("KEV"),
                    t("listed") if severity.get("kev") else t("not listed"),
                ),
                (
                    glossary.mark("priority score", t("priority")),
                    (
                        t(
                            "incomplete: {signals} unknown. An unlisted EPSS or CVSS "
                            "is recorded as unknown and not as zero, because zero "
                            "would sort the newest vulnerabilities to the bottom."
                        ).format(
                            signals=e(
                                ", ".join(score.get("priority_unknown_signals") or [])
                            )
                        )
                        if score.get("priority_incomplete")
                        else t("complete")
                    ),
                ),
            ]
        )
        + "<h2>"
        + glossary.mark("layer", t("Routing"))
        + "</h2>"
        + kv(
            [
                (t("layer"), e(routing.get("layer"))),
                (t("why"), e(routing.get("why"))),
                (t("tasks"), e(routing.get("tasks"))),
            ]
        )
        + f'<h2>{t("Score")}</h2>'
        + kv(
            [
                (
                    glossary.mark("applicability score", t("applicability")),
                    e(score.get("applicability_score")),
                ),
                (
                    glossary.mark("priority score", t("priority")),
                    e(score.get("priority_score")),
                ),
                (t("calibration"), e(score.get("calibration_state"))),
                (t("weights digest"), e(score.get("weights_digest"))),
            ]
        )
        + vector
        + "<ul class=tight>"
        + "".join(absent)
        + "</ul>"
        + f'<h2>{t("What upstream said")}</h2>'
        + kv(
            [
                (t("status"), e(upstream.get("status"))),
                (t("status notes"), e(upstream.get("status_notes"))),
                (
                    glossary.mark("reason class", t("reason class")),
                    e(upstream.get("reason_class")),
                ),
                (t("derived by"), e(upstream.get("derived_by"))),
                (t("impact statement"), e(upstream.get("impact_statement"))),
                (t("action statement"), e(upstream.get("action_statement"))),
            ]
        )
        + _findings_section(current, item, finding)
        + _correction_section(current, item, correction)
        + f'<h2>{t("The record as stored")}</h2>'
        + f'<details><summary>{t("scored.jsonl entry")}</summary>'
        + json_block(item)
        + "</details>"
    )
    return page(f"{cve} on {component}", body, current)


def _asymmetry(proposal, requirement, rejected, item) -> str:
    """What this record's direction demands, and what is missing if anything is.

    Invariant 3 in the interface. Toward more risk there is nothing to show but the
    fact that nothing is needed; toward `not_affected` the requirement list, the
    conditions that did not pass, and - if the writer would drop it - the writer's
    own sentence about why.
    """
    status = proposal.get("status")
    if status in data.RISK_INCREASING:
        return (
            f'<div class="note ok"><b>{t("No approval needed.")}</b> '
            + t(
                "<code>{status}</code> raises the stated risk, which is always free "
                "(invariant 3). The statement is written without anyone's signature, "
                "so there is no button for it."
            ).format(status=e(status))
            + "</div>"
        )
    if status != "not_affected":
        return (
            f'<div class="note"><b>{t("No proposal.")}</b> '
            + t(
                "Nothing was proposed for this record, so there is nothing to "
                "approve. It is in the queue because of where it was routed."
            )
            + "</div>"
        )

    missing = [
        check
        for check in item.get("checks") or []
        if check.get("result") != "pass"
    ]
    out = (
        '<div class="note"><b>'
        + t("This moves toward not_affected.")
        + "</b> "
    )
    if requirement:
        out += (
            t(
                "<code>policy/evidence-requirements.yaml</code> lists {n} "
                "requirements for <code>{justification}</code>, decidable by {who}:"
            ).format(
                n=len(requirement.get("requires") or []),
                justification=e(proposal.get("justification")),
                who=e(requirement.get("decidable_by")),
            )
            + "<ul class=tight>"
            + "".join(f"<li>{e(name)}</li>" for name in requirement.get("requires") or [])
            + "</ul><p>"
            + t("Evidence sources it names: ")
            + e(", ".join(requirement.get("evidence_sources") or []))
            + "</p>"
        )
        if requirement.get("note"):
            out += f"<p><small>{e(requirement['note'])}</small></p>"
    else:
        out += t(
            "The justification <code>{justification}</code> is not one "
            "<code>policy/evidence-requirements.yaml</code> names, so no evidence set "
            "can complete it."
        ).format(justification=e(proposal.get("justification")))
    out += "</div>"

    if missing:
        out += (
            '<div class="note refused"><b>'
            + t("Conditions that did not pass.")
            + "</b><ul class=tight>"
            + "".join(
                f"<li><code>{e(check['id'])}</code>: {e(check.get('detail'))}</li>"
                for check in missing
            )
            + "</ul></div>"
        )
    if rejected:
        out += (
            '<div class="note refused"><b>'
            + t(
                "The writer would drop this statement, so there is nothing to "
                "approve."
            )
            + "</b><p>"
            + e(rejected["why"])
            + "</p><p><small>"
            + t(
                "This wording is <code>tools/aaa/overlay.py</code>'s own. There is no "
                "button because the writer refuses the statement at write time."
            )
            + "</small></p></div>"
        )
    return out


def packages(current: data.Run, component: str) -> bytes:
    view = current.package_view
    entries = view.get("packages") or []
    summary = view.get("summary") or {}
    base = f"/run/{urllib.parse.quote(current.run_id)}"

    if component:
        entries = [entry for entry in entries if entry["component"] == component]

    def counts_cell(entry, key):
        block = (entry.get("counts") or {}).get(key) or {}
        return (
            "<br>".join(f"{e(k)} {e(v)}" for k, v in sorted(block.items())) or "&mdash;"
        )

    rows = []
    for entry in sorted(entries, key=lambda p: -(p["counts"].get("total") or 0)):
        residual = entry.get("residual_without_affected_files") or []
        rows.append(
            [
                f'<a href="{base}/packages{q(component=entry["component"])}">'
                f'{e(entry["component"])}</a>',
                e(entry.get("versions")),
                e((entry["counts"] or {}).get("total")),
                _reach_cell((entry.get("identifiers") or {}).get("usable")),
                "<ul class=tight>"
                + "".join(f"<li>{e(signal)}</li>" for signal in entry.get("signals") or [])
                + "</ul>",
                counts_cell(entry, "entry_states"),
                counts_cell(entry, "proposals"),
                counts_cell(entry, "routed_to"),
                counts_cell(entry, "gate"),
                counts_cell(entry, "crosscheck"),
                (
                    f"<details><summary>{len(residual)}</summary>"
                    + "<br>".join(e(cve) for cve in residual)
                    + "</details>"
                    if residual
                    else "0"
                ),
                "<details><summary>"
                + t("{n} classes").format(n=len(entry.get("reason_classes") or {}))
                + "</summary>"
                + "<br>".join(
                    f"{e(k)} {e(v)}"
                    for k, v in sorted((entry.get("reason_classes") or {}).items())
                )
                + "</details>",
            ]
        )

    body = (
        "<p class=lede>"
        + t(
            "Per package, because a package-level answer removes records rather than "
            "deciding them one at a time: one upstream release closing 459 residual "
            "CVEs in a single component."
        )
        + "</p>"
        + cards(
            [
                (t("components"), summary.get("components")),
                (t("with residual CVEs"), summary.get("with_residual")),
                (t("with a signal"), summary.get("with_signals")),
            ]
        )
        + "<p class=note>"
        + e(view.get("note"))
        + "</p>"
        + (
            f'<p><a href="{base}/packages">{t("show all components")}</a></p>'
            if component
            else ""
        )
        + table(
            [
                t("component"),
                t("versions"),
                t("records"),
                t("identifier reach"),
                t("signals"),
                glossary.mark("entry state", t("entry states")),
                t("proposals"),
                glossary.mark("layer", t("routed to")),
                glossary.mark("gate", t("gate")),
                glossary.mark("crosscheck", t("crosscheck")),
                t("residual without affected files"),
                glossary.mark("reason class", t("reason classes")),
            ],
            rows,
            table_id="packages",
            numeric=(2,),
        )
    )
    return page(t("Per package"), body, current)


def glossary_page() -> bytes:
    """Every term at once, for a reader who wants the vocabulary rather than a page.

    The `?` popups answer a term where it appears; this answers "what are all of
    them", which is the question somebody arriving at the repository has.
    """
    rows = []
    for term in glossary.all_terms():
        english, japanese, where = glossary.TERMS[term]
        rows.append(
            [
                f"<code>{html.escape(term)}</code>",
                japanese if i18n.language() == "ja" else english,
                f"<code>{html.escape(where)}</code>",
            ]
        )
    body = (
        "<p class=lede>"
        + t(
            "The terms these pages use, and where each one is defined. Where a file in "
            "this repository settles a term's meaning, that file is named and the "
            "values are read from it."
        )
        + "</p>"
        + table([t("term"), t("meaning"), t("where it is defined")], rows, table_id="terms")
    )
    return page(t("Glossary"), body)


def error(message: str, status: int) -> bytes:
    return page(
        f"{status}",
        f'<div class="note refused">{e(message)}</div>'
        f'<p><a href="/">{t("back to the registered builds")}</a></p>',
    )
