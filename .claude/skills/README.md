# Agent skills for this repository

Two vendored skills, for writing rather than for the pipeline. The Skills the
pipeline routes work to live in `skills/` and are a different thing: those produce
evidence and proposals inside an assessment, these shape what a person or an agent
writes in this repository.

Each directory is upstream's content unchanged, with upstream's `LICENSE` beside
it. Both are MIT. `THIRD-PARTY.md` records the same list.

| skill | use it for | upstream |
|---|---|---|
| `simplified-technical-english` | procedures and reference pages: `docs/content/*/verify/`, `docs/content/*/reference/`, script `--help` text, error messages. ASD-STE100 discipline - one instruction per sentence, 20 words for a step and 25 for an explanation, active voice, one word per concept | [Cyberger877241/agent-skill-simplified-technical-english](https://github.com/Cyberger877241/agent-skill-simplified-technical-english) |
| `ponytail` | code. Stop at the first solution that holds: does this need to exist, is it already here, does the standard library do it | [DietrichGebert/ponytail](https://github.com/DietrichGebert/ponytail) 4.9.0 |

## Prose is checked with a tool rather than a vendored skill

`suikou check <path>` reports local findings and document metrics for both English and
Japanese, and detects which it is reading. `--format json` gives the same report with the
metric names and thresholds. It replaces the English and Japanese prose skills this
directory used to vendor, which checked the same patterns by prompt.

It is not copied in here. It is a tool, so it is installed rather than vendored, the way
the validator and `nwa` are; `THIRD-PARTY.md` carries its licence and the install command.
Its configuration is `.suikou/`, whose README says what each file holds, which type each
page declares, and when to rebuild the vocabulary.

It reports candidates rather than verdicts, and a finding on prose that was already there
is not a reason to rewrite that prose in an unrelated change.

## Where they disagree with this repository

`ponytail` and the invariants in `AGENTS.md` can pull in opposite directions. The
invariants win. A digest check, a refusal path and a test that pins one condition
are not over-engineering here, whatever their line count.

`simplified-technical-english` wants one instruction per sentence and a word limit.
A design page explaining why a refusal exists is not a procedure, so apply it to the
pages that instruct and leave the ones that explain to `suikou`.
