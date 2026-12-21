# Where things are

The reference pages list the repository's files and the pipeline stages in the same units. They leave the design rationale to other pages, so use them to look up where a file is and what each stage reads and writes.

*A Japanese version of this page is at [日本語](../../ja/reference/)*

## Which page to open {#pages}

The table below gives the page to open for each purpose, together with what that page holds.

| Page | What it holds |
|---|---|
| [tools and skills](files.md) | Every module in the three layers of `tools/`, the procedural and reasoning Skills in `skills/`, a reading order, and where the documents and diagrams are |
| [scripts and workflows](scripts.md) | Each script in `scripts/`, the model runners, `.github/workflows/`, `scenarios/`, `tests/` and `runs/` |
| [The review application](webapp.md) | What `webapp/` shows and writes, and the rule for choosing one of the two review routes |
| [Data flow (extraction to registration)](dataflow.md) | What the build, extract and register stages read and write, and which digest covers what |
| [Data flow (the loop)](dataflow-loop.md) | The inputs and outputs of the advisory snapshot, assess, propose and review stages, and the broker subcommands |
| [Vocabulary](vocabulary.md) | The fields this repository defined, the closed sets of values, and where each one is defined |

Where you are after the reasons behind the design, open [The design](../design/index.md). Where you are after a measured figure, open [Bases and denominators](../findings/index.md).

## The code is canonical {#canonical}

Each tool's docstring is canonical, and these pages are no more than a summary of it.

Where a page and the code disagree, the code and the repository's own documents are right. Treat the page as the thing to fix, rather than changing the code to match a page.
