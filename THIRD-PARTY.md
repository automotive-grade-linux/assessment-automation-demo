# Third-party material in this repository

Everything written here is ours: the code and the data under Apache-2.0
(`LICENSE`), the documentation pages and diagrams under CC BY 4.0
(`LICENSE-docs`). What follows is the material that came from somewhere else and stays
under its own licence or terms. Nothing in this list is relicensed by being
committed here, and every copy keeps the notices it arrived with. `NOTICE` states
the attributions a redistribution has to carry; this page is the full inventory
behind them.

The rule the repository follows is that a copy exists only where a digest has to
attest what was read. Advisory data moves, so a run that cites it has to keep it;
tools do not move, so they are pinned and fetched rather than vendored.

## Advisory data, under `registry/advisory/<date>/<build-id>/`

| path | what it is | source | terms |
|---|---|---|---|
| `cve-records/CVE-*.json` | CVE Records, copied unchanged | CVE List V5, published by the CVE Program | CVE Program Terms of Use. Attribution to the CVE Program; CVE is a registered trademark of MITRE |
| `advisories.json` | one CVSS base score and vector per CVE, extracted from the NVD feed | NVD, via `fkie-cad/nvd-json-data-feeds` | NVD data is a work of the U.S. government, free to use; NIST asks for attribution and does not endorse any use. The feed repository's own tooling is MIT |
| `epss.csv` | EPSS score and percentile for the CVEs in one run, with the model version and score date in the first line | EPSS, published by FIRST | Free to use; FIRST asks that EPSS be cited when results are published |
| `kev.json` | the Known Exploited Vulnerabilities catalogue as published | CISA | A work of the U.S. government; CISA states no copyright |
| `patch-corpus/*.patch` | upstream commits, copied unchanged, addressed by commit SHA | the projects below | each patch is under its own project's licence |
| `scan.*.json` | output of a scanner run we performed | Grype (Anchore, Apache-2.0), over its own vulnerability providers | the tool is Apache-2.0; the advisory text it quotes comes from its providers |

`patch-corpus/index.json` records, for every patch, the URL it came from and the
digest of what was read. The projects that appear on the reference build:

| project | licence |
|---|---|
| `python/cpython` | Python Software Foundation License 2.0 |
| `openssl/openssl` | Apache-2.0 |
| `Perl/perl5` | Artistic-1.0-Perl or GPL-1.0-or-later |
| GNU `coreutils`, `diffutils`, `patch` | GPL-3.0-or-later |
| `acl`, `attr` | GPL-2.0-or-later, with LGPL-2.1-or-later libraries |
| `libexpat` | MIT |

A patch is source, so redistributing it is what these licences allow, and each
file keeps its commit message, author and `Signed-off-by` lines. If a copy is
unwanted in a redistribution, delete the `.patch` files and keep `index.json`:
`scripts/prefetch-patches.py` re-fetches them, and a commit SHA addresses the
same content.

## Build output, under `registry/builds/<build-id>/`

These are artefacts our own build produced with OpenEmbedded's `create-spdx-3.0`
and `sbom-cve-check`. They describe third-party software rather than containing
it. The parts worth naming are these.

- `normalized.spdx.json` keeps the text of a licence when an expression names a
  `LicenseRef-`, so the definition does not go missing. Those texts are the
  licences of the packaged software.
- `evidence-bundle/*.json` and `compiled-index.json` are lists of file paths
  inside upstream source archives. Paths, not content.

`*.vex.json` and `*.sbom-cve-check.yocto.json` are the two upstream artefacts
copied in unchanged, because their digests are what a verdict cites. They contain
absolute paths from the machine that built them.

## Patches against oe-core, under `build-config/patches/`

One patch remains, and it changes files under `meta/lib/oe/`. OpenEmbedded-Core's
metadata is MIT (`meta/COPYING.MIT` in oe-core), so it carries that licence rather
than this repository's Apache-2.0.

Five patches were removed on 2026-12-02 because oe-core's wrynose branch now
carries all of them. `build-config/README.md` lists each one against the upstream
commit that superseded it.

## Agent skills, under `.claude/skills/`

Vendored unchanged, each with upstream's `LICENSE` beside it. `.claude/skills/README.md`
says when to use which.

| skill | source | licence |
|---|---|---|
| `simplified-technical-english` | [Cyberger877241/agent-skill-simplified-technical-english](https://github.com/Cyberger877241/agent-skill-simplified-technical-english) | MIT |
| `ponytail` | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) 5.3.3 | MIT |

## Tools that are pinned, not bundled

| tool | licence | how it is used |
|---|---|---|
| spdx/tools-java | Apache-2.0 | the SPDX validator. Fetched by `just validator` and pinned by version and digest |
| openvex/vexctl | Apache-2.0 | the OpenVEX reference implementation. Fetched by `just vexctl`, pinned the same way |
| Grype | Apache-2.0 | the second-opinion scanner, run by `scripts/scan-image.sh` |
| `ijson`, `PyYAML`, `pytest` | BSD-3-Clause, MIT, MIT | the only Python dependencies (`requirements.txt`) |
| B1NARY-GR0UP/nwa | Apache-2.0 | the licence header tool, run by `just license-headers` and `just license-check`. `go install github.com/B1NARY-GR0UP/nwa@latest`, and not pinned by digest: it writes source headers and reads no artefact a verdict cites |
| [KazuyoshiAkiyama/suikou](https://github.com/KazuyoshiAkiyama/suikou) | MIT OR Apache-2.0 | the prose lint, run as `suikou check <path>` on English and Japanese. Reads documents and writes none. `cargo install --git https://github.com/KazuyoshiAkiyama/suikou suikou-cli --features lindera-unidic`, or the release archive, which embeds the dictionary |

## Trademarks

Yocto Project and OpenEmbedded are trademarks of the Linux Foundation. CVE is a
registered trademark of MITRE. This repository is not affiliated with, endorsed
by or sponsored by any of them.
