# The review application

*A Japanese version of this page is at [日本語](../../ja/reference/webapp/)*

`webapp/` is the application a reviewer reads a verdict in and approves it through. It is the
alternative to approving through a GitHub pull request, so one generation never goes through
both. This page states what the application shows, what it writes, and which file holds which
job.

## The two routes are never used together {#one-or-the-other}

A generation is reviewed either through GitHub Actions or through this application. If both
recorded an approval for the same generation, one human act would produce two answers.

Before it offers to approve, it reads `vex/index.jsonl` in the registry. Where somebody has
already approved, it shows who approved and when, and offers no button.

`scripts/register-vex.sh` refuses a second approval with different content, whichever route it
came from. Because an artefact is what enforces the exclusion, this application holds no
configuration flag that pretends to.

## Only the standard library {#stdlib-only}

It uses `http.server`, HTML assembled on the server, and 20 lines of plain JavaScript to filter
and sort a table. Because a build machine has no network, no page links to a CDN.

The default bind of loopback is one of the points of this application. Because it reads the
registry and records approvals, giving it `0.0.0.0` exposes both the reading and the writing.

## The format and its version go in the name {#naming}

Every feature carries the format it handles and that format's version in its name. This is how
`tools.spdx.org` names things: the verb, then which version of which format it acts on.

The navigation items are `Browse SPDX 3.0.1`, `Validate SPDX 3.0.1`, `Browse OpenVEX v0.2.0`,
`Conformance Check OpenVEX v0.2.0` and `Compare SPDX 3.0.1`.

The version string is read from the document itself: for SPDX from `specVersion` on the
`CreationInfo` element, and for OpenVEX from the end of `@context`. Writing it as a constant in
the application would make it a second claim about the document, with nothing to decide which
one is right where they disagree.

Validate and Conformance Check are separate items for two reasons: `tools.spdx.org` is arranged
the same way, and each answers a different question. What `Validate SPDX 3.0.1` shows is the
verdict returned by spdx/tools-java, an implementation this repository did not write.
`Conformance Check OpenVEX v0.2.0` holds three claims that differ from one another: ours is
conformance, `vexctl`'s is that a parser could read the document, and the consumer's is what it
can act on at the time of the assessment.

The two live on separate pages rather than inside sections of one page, so that a reader
reaches the distinction before the detail.

## Japanese, English, and what is not translated {#i18n}

The switch is `?lang=ja`, and the chosen language is kept in a cookie. Appending the query to
every link was rejected, because that means rewriting every `href` and getting one of them
wrong.

Only sentences the application wrote itself are translated, and a value read out of an artefact
is emitted in the artefact's words in either language. That covers `guarantee_note`, the
`detail` of a gate condition, the sentence `tools/aaa/overlay.py` writes when it drops a
statement, and a program's output. Because what a reviewer approves is the artefact itself, the
Japanese page says so in its footer.

A term of the vocabulary is left untranslated where it appears. Both `not_affected` and
`vulnerableCodeNotInExecutePath` are values inside a document, so they are emitted as spelled,
with a `?` beside them.

The explanation that `?` opens is HTML's own `popover`, so no JavaScript is used for this part
either. Where a term's meaning is decided by a file in this repository, the explanation names
that file rather than restating it: the requirements of the five justifications come from
`policy/evidence-requirements.yaml`, and the camelCase and snake_case spellings come from
`JUSTIFICATIONS` in `tools/aaa/overlay_vex.py`. Paraphrasing either one here would go quietly
stale when the policy changes.

[Vocabulary](vocabulary.md) is the canonical source for the definitions of these values.

## The files {#modules}

| File | What it holds |
|---|---|
| `webapp/README.md` | What it is, what it does not do, the list of paths, and an honest list of what it cannot do |
| `webapp/__init__.py` | The package entry point. It holds no logic |
| `webapp/server.py` | A route goes in and bytes come out. `--bind` defaults to `127.0.0.1`. An artefact a page links to is allowed by name rather than derived from the URL. A run id from a URL is tested against a pattern, and the resolved directory is tested for being inside the place it should read |
| `webapp/data.py` | Reads the registry and the run, and states which record needs a person. It holds no rules of its own: whether `not_affected` can hold is decided by `build` in `tools/aaa/overlay.py`, and what an approval covers by `approved_keys` in `tools/aaa/record_approval.py`. The queue is the only thing it derives. The cache has two levels. The 44 MB `scored.jsonl` keys on that file's version alone, and the rest of a run keys on each entry's name, mtime and size, because this filesystem reports `st_mtime_ns` to the millisecond. The key is the resolved path and not the run id |
| `webapp/render.py` | HTML assembled on the server. The stylesheet and the script live inside the same file. Every page ends with the run id and the manifest digest. An artefact's wording is quoted rather than paraphrased. The three OpenVEX checks go under three headings, each with its own guarantee |
| `webapp/i18n.py` | Japanese and English. The key of the table is the English original. It is never a minted identifier, so a reader of `render.py` sees the sentence that reaches the screen instead of `queue.lede.2`, and an untranslated entry falls back to English structurally. What is lost in exchange is silence. Fixing the English orphans the translation, and nothing appears on the page. `tests/test_webapp.py` closes that. The language lives in a `ContextVar`, because the server is a `ThreadingHTTPServer` and a module variable would let two requests read each other's setting |
| `webapp/glossary.py` | Emits a term's explanation where the term appears. `?` opens HTML's `popover`. Several buttons can point at one popover, so a term that appears on six rows of a table still needs one element. What a file decides is not restated. The terms used are recorded in a `ContextVar` and `page()` emits exactly those popovers, because threads are reused and a module variable would leak the previous page's terms |
| `webapp/compare.py` | Names the pairs of documents worth comparing, and delegates the comparison itself to `tools/sbom/compare.py`. The comparison is not implemented here. What this adds is only which pair a reviewer wants: a document and its registered copy, the index and its registered copy, and this generation's overlay against another generation's. compare's three exit statuses are read as three answers and never folded into one |
| `webapp/approve.py` | The write path. It calls three programs in the order `review-merge.yml` runs them: `tools/aaa/record_approval.py`, `record` in `tools/aaa/regress.py`, and `scripts/register-vex.sh`. Four refusals come before any of them run: no approver, that generation is already approved, a statement whose evidence falls short, and a page that does not reflect the delta. Nothing is rewritten. What an approval creates is a file |
| `webapp/correct.py` | The other write path. It routes a reviewer's disagreement to the artefact that produced the verdict, calling the same programs an `improve:` comment reaches through `skill-update.yml`: `scripts/classify-improvement.sh`, the per-target script, and `scripts/skill-regression.sh`. `scripts/open-skill-pr.sh` is excluded deliberately, because a pull request is how the GitHub route reviews the correction itself. In this application `git diff` is that. Three refusals come first: no reviewer, a target the policy does not list, and nothing to route. Exit status 2 is a result rather than a failure |
| `webapp/finding.py` | Triage itself. It records what a reviewer investigated and established, through `tools/aaa/record_finding.py`. It offers only the (justification, evidence id) pairs the policy allows: the claims marked `decidable_by: human` and, inside those, the ids marked `satisfied_by: human_statement`. A control the program would refuse is not rendered. It fills in which build and which registration digest the statement was made against. It does not move a status: the manifest pins `corpus/findings/`, so the next generation re-derives the proposal with it as an input |
