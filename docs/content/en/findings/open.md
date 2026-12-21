# Not yet measured

This list holds the items that were not measured and why each one matters. [Bases and denominators](index.md) holds the measurement base and the denominators; this list shows the holes that are open on that base.

*A Japanese version of this page is at [日本語](../../ja/findings/open/)*

## Not yet measured {#not-yet-measured}

| Item | Why it matters |
|---|---|
| The file list of the assembled image | `init_unit_evidence` asks a question about the image. No registered artefact holds the answer. It is one reason an L3 proposal waits for a human decision (see [One generation end to end](generation.md#what-the-model-returned)) |
| Re-reading the citations into tool results | `reconcile.py verify` cannot resolve `subject.`, `context.` and the broker calls. Verification fails even on a match that was inferred correctly. How to fix it is undecided: either run the citation again, or match it against the run's access log |
| Re-measurement with `sbom-cve-check` v1.3.3 | The Makefile filter changes the verdict counts. The reference build was measured with v1.3.1 behaviour (see [What the primary assessment left](primary.md#inside-sbom-cve-check)) |
| Source fetching through `PREMIRRORS` | `scripts/fetch-sources.sh` tries only the recipe's own URL, so it does not reach the `openssl` archive |
| Exercising a verdict reversal and re-approval on real data | Only the scenario tests exercise it. It is the other half of the correction loop |
| A run with `--triage-scope all` | A CVE on a build tool is a supply-chain question. It is worth measuring separately from the question about the product (see [Product scope](scope.md#triage-scope-all)) |
| The sstate and `do_create_spdx` signature | A hole may remain in the freeze (see the known gaps in [Implementation status](../status.md#known-gaps)) |
| Package hashes implemented upstream | Two of the CISA 2026 Minimum Elements become complete there (see [Defects to report upstream](upstream.md#defect-10-no-package-hash)) |

[Implementation status](../status.md#next) references this list. The next items to implement are chosen from the rows above, highest effect first.

## How to read this list

The list names what was not measured. It does not name what does not work. [Known gaps](../status.md#known-gaps) holds the missing implementation, and [Out of scope](../status.md#out-of-scope) holds what was excluded on purpose.

When one of these items is measured, report the figure on the base in [Bases and denominators](index.md#baseline). If another base was used, put the identifier of that base beside the figure.
