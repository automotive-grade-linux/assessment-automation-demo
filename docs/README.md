# `docs/`: the documentation site

A zensical site, bilingual (English and 日本語), published to GitHub Pages by [.github/workflows/pages.yml](../.github/workflows/pages.yml).

zensical reads a MkDocs configuration and renders with Material for MkDocs, so the presentation layer is the theme. There is no layout, no stylesheet and no submodule in this repository: one configuration file and the markdown are the whole site.

## Every document is a page

All the markdown lives under `content/ja/` and `content/en/`, once per language, and a test enforces that. The cover `content/index.md` is outside both, because it belongs to neither language. A summary page beside a full document is two copies of one argument, and keeping the two in agreement is a maintenance cost this project avoids.

| section | what it holds |
| --- | --- |
| `design/` | why the design is shaped this way, with the completeness gate, the identifiers, the judgement boundary and the correction loop as pages of their own |
| `pipeline/` | the stages, and what splitting the pipeline across two repositories takes |
| `sbom/` | the normalised SBOM field by field, the CISA 2026 Minimum Elements, and what validates it |
| `findings/` | the record of the evidence: every measurement with its denominator and its attribution |
| `verify/` | the three paths for verifying by hand, and the repository settings |
| `reference/` | where everything is, the data flow per stage, and the vocabulary this repository defined |
| `status.md` | what is built, what is out of scope, and what comes next |

This README is the exception, because it explains how to build the site, and that is not something the site should say about itself.

## One build, with the cover as the language entry

What zensical cannot do is set a canonical language per page: a project carries one. What it can do is emit several directories from one build. So the cover concentrates the language choice and nothing else has to switch. `content/index.md` carries the two links, `nav` splits into a Japanese section and an English section, and one build writes `site/ja/` and `site/en/`. suikou's own site decided it this way, and its D-60 records why.

The price is that the English pages also carry `lang="ja"`, because the canonical language is the project's rather than the page's. Screen readers and hyphenation are therefore not ideal on them.

```bash
./scripts/build-docs.sh      # both languages into site/
zensical serve               # both languages, with live reload
```

`requirements.txt` pins **zensical 0.0.70**. Use the same version locally. An unpinned tool is an unrecorded input, which undermines the reproducibility this repository claims.

The configuration sets no `site_url`, so the output carries no deployment address and every link is relative. The same bytes serve from a user page, a project page under a path prefix, or a private-Pages hostname.

## Layout

```
../mkdocs.yml          the whole site: docs_dir docs/content, site_dir site
content/index.md       the cover, and the entry to either language
content/ja/**          the Japanese content -> site/ja/
content/en/**          the English content  -> site/en/
content/<lang>/diagrams/   the SVG diagrams, one directory per language
../site/               the build output. Ignored
```

The navigation is written out in full in the configuration, once per language section. A page that is not in `nav` still builds, but nothing links to it, so adding a page means editing both sections.

## Headings, anchors and front matter

A page has no front matter. It starts at its `h1`, and the navigation label comes from `nav` rather than from a `title` key.

Every heading a link points at carries an explicit anchor:

```markdown
## What the gate refused {#reference-build-outcomes}
```

The anchor is the same string in both languages, lower-case ASCII with hyphens. Code cites some of them as provenance — `tools/sbom/crosscheck.py` points at `findings/recall.md#post-ship-recall`, and others like it — so an anchor is a reference point and not a decoration. Before renaming or removing one, run

```bash
grep -rn '#<anchor>' tools scripts tests policy .github
```

and repair what cites it. Generated ids are not used, because editing a heading would change one and break the citation silently.

The predecessor of this rule was a set of section numbers (`§6c`, `§6d` and the rest) that appeared nowhere in the headings and relied on the order of the sections. Whether a citation still resolved could not be checked by a machine. That is why the numbers are gone.

## Diagrams

Write the SVG to `content/<lang>/diagrams/name.svg`, once per language, and reference it relative to the page.

```markdown
![what it shows](../diagrams/name.svg)
```

A diagram carries text, so it is a translated page like any other. There is no render hook that inserts the language: the diagram sits inside the language's own content directory, so the relative path is the same in both languages and resolves to that language's copy.

## Translations and the language switcher

A page is a translation of another when their paths match under `content/ja/` and `content/en/`, and `tests/test_invariants.py` fails on a page that exists in one language only.

The theme has no language switcher, because a switcher needs a canonical language per page. The cover is the entry, and each page also carries a link to its counterpart on its first lines.

## Notes on the markdown

- The extensions enabled are `admonition`, `attr_list`, `md_in_html`, `tables`, `toc` with permalinks, `pymdownx.highlight` and `pymdownx.superfences`. A page that needs more needs an entry in the configuration.
- `attr_list` is what makes `{#anchor}` work. Removing it would turn every anchor into literal text.
- The table of contents comes from the `toc` extension and the theme's `toc.follow`.

## Numbers on this site

The repository rule applies to a page. Any figure carries the run id and the manifest digest it came from, and states which denominator it uses. See *Reporting numbers* in the root [AGENTS.md](../AGENTS.md).
