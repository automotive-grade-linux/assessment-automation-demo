# assessment-automation-demo

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)
[![pages](../../actions/workflows/pages.yml/badge.svg)](../../actions/workflows/pages.yml)
[![site](https://img.shields.io/badge/site-Pages-blue)](https://automotive-grade-linux.github.io/assessment-automation-demo/)

A proof of concept for automating the assessment of SBOM operations. It decides, from an SBOM and from what the build knows, which known vulnerabilities and which licence obligations actually apply to a product, and it can show afterwards why. It runs on the output of a real Yocto build.

> **A proof of concept and not a product.** It runs end to end and the figures it reports are real, and each one comes from a single reference build and carries that build's id and manifest digest. There is no support commitment, and the interfaces may change.

## Why it exists

A product has to stay explainable. For one version of one product it should be possible to state afterwards which open-source components it contained, how each licence obligation was met, and how each known vulnerability was handled, with the evidence for every answer. Done by hand, that does not scale. Vulnerabilities are published daily, and the same package is investigated again for every product it appears in.

Which part of that work can be automated cannot be answered on paper. This repository was built to answer it by running the whole thing once on a real build and measuring the result: how much of the assessment is settled mechanically, what a build has to hand over for the rest to be decidable at all, where inference helps, and where a person is unavoidable. Those answers are the point of the exercise, and they are on the [findings](docs/content/en/findings/index.md) page with the denominator for every figure.

## Goals

**Explainable.** For any verdict, the inputs that produced it can be established afterwards.

**Reproducible.** Every input is pinned by digest, commit hash or model identifier and recorded in a manifest, so the same inputs give the same result and an audit can re-run it.

**Investigated once.** A fact that holds regardless of the product is established once per package and reused. A judgement that depends on the product is recorded per product.

**Decided by a person.** Inference gathers evidence and proposes. A status changes only when a person approves, and no path exists on which a model's output alone changes a verdict.

Raising the stated risk of something requires no evidence. Lowering it requires a named justification, the evidence that justification requires, and an approval, because absence of evidence is not evidence of absence. A correction names the artefact that produced the wrong answer rather than editing the answer, so every verdict keeps the inputs it came from.

## What it does today

The vulnerability path. Yocto's `sbom-cve-check` already produces the deterministic verdicts for the CVEs a build carries, so this repository does not re-implement vulnerability matching. It verifies what upstream asserted, refuses what its own inputs cannot support, supplies the inputs upstream was missing, and records every step.

Everything the assessment reads is frozen at one point, when a build is registered. Before that is the build, and after it no stage reads a build directory again. Licence determination, policy evaluation, developer tickets, dashboards and outward provision belong to the same pipeline and are not implemented here.

## Install

```bash
pip install -r requirements.txt
```

`ijson`, `PyYAML` and `pytest` are the only dependencies. The SPDX validator and `vexctl` are fetched by `just validator` and `just vexctl`, pinned by version and digest.

## Usage

```bash
just              # the recipes, and what each one is for
just scenarios    # the whole loop offline, in seconds, with no credentials
just walkthrough  # the pipeline step by step, every command printed before it runs
just review       # the review pages at http://127.0.0.1:8931/
```

`just` is an interface over `scripts/`, and every script also runs on its own.

## Documentation

| document | what it is |
|---|---|
| [design](docs/content/en/design/index.md) | how it works, and why each part has that shape. Start here |
| [findings](docs/content/en/findings/index.md) | every measurement, with its denominator |
| [pipeline](docs/content/en/pipeline/index.md) | each stage, and what it reads and outputs |
| [verify](docs/content/en/verify/index.md) | how to check it by hand: offline, from a build, and on GitHub |
| [status](docs/content/en/status.md) | what runs, what is out of scope, and which decisions are open |
| [the normalised SBOM](docs/content/en/sbom/index.md) | every field it keeps, and what validates it |
| [files](docs/content/en/reference/files.md) | what every file in the repository is for |
| [process.svg](docs/content/en/diagrams/process.svg) | one diagram: what is verified, what is refused, and who decides |
| [AGENTS.md](AGENTS.md) | the invariants the design rests on, and the working rules that follow from them |

The documentation and the review pages are bilingual (English and 日本語). Text quoted out of an artefact is not translated, because a reviewer approves what the artefact says rather than a paraphrase of it.

## Licence

Copyright 2026 Honda R&D Co., Ltd.

The code and the data are Apache-2.0 ([LICENSE](LICENSE)). The documentation pages and the diagrams are CC BY 4.0 ([LICENSE-docs](LICENSE-docs)), so a page can be quoted or translated elsewhere with attribution. [NOTICE](NOTICE) and [THIRD-PARTY.md](THIRD-PARTY.md) carry the attributions and the inventory behind them.
