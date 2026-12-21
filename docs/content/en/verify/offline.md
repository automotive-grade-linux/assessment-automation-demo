# Path A: run the loop offline

*A Japanese version of this page is at [日本語](../../ja/verify/offline/)*

This page gives the steps to run the assessment loop once on synthetic data, taking it from
registration to the next generation in a minute. The single run also shows what each case
produces, which is confirmed in the output rather than described here. The shared preparation
that every path needs is in [Three paths](index.md).

## Prerequisites

Finish the shared preparation in [Three paths](index.md) before starting here, which means that
`just` and the Python dependencies are installed and that `just test` passes.

This path runs without a build machine and without a network, because the Yocto build
environment, `.env`, Java and the validator jar are needed on path B alone.

What this path establishes is that the assessment loop completes one turn, from registration
through to the next generation. The figures in the synthetic data do not become measurements.

## Steps

### A-1. Run the scenario tests {#path-a}

Path A uses synthetic data in place of a real build, and that data holds a synthetic SBOM and
synthetic CVE records. That fixture, `scenarios/register_fixture.py`, registers it through the
same procedure a real build takes, so the path runs the same chain of scripts as the GitHub
workflow.

```bash
just scenarios
```

### A-2. Clean up {#a-2-clean}

```bash
just clean
```

`registry/` stays behind, and removing it takes the explicit `just clean --registry`. Because a
person decides whether tracked state is removed, cleanup does not do it by default.

## Confirmation

The output confirms each of the points below, paired with the line that shows it.

| What to confirm | Output |
|---|---|
| The manifest digest differs between generation 1 and generation 2 | The `-gen1` and `-gen2` digests in the summary differ |
| A correction changes an input, and a CVE nobody could see surfaces | `delta gen1 -> gen2` holds `CVE-2026-11008__libyaml.json` |
| No approved verdict was reversed in silence | `regression … "verdict": "clean"` |
| Nothing short of evidence becomes `not_affected` | `CVE-2026-11007 / libpam: … gate failed → under_investigation` |
| A prose comment is refused rather than processed | `refused, as designed` |
| An unapproved `not_affected` blocks the release decision | `generation 2: not_releasable` |

The first four show that the assessment loop ran one full turn, while the last two show what it
refuses when the evidence or the approval is missing. Those two points carry the core of the
design.

Measurements are taken from [Bases and denominators](../findings/index.md), and a figure quoted
outside this repository carries its run id and its manifest digest.

The steps to register a real build are in [assess a real build](build.md), and the steps to
check approval on a pull request are in [approve on GitHub](github.md).
