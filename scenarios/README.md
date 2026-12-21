# The scenario tests

Two ways to run the same loop. The GitHub form exercises the review path, the local form is its rehearsal, and both execute the same scripts.

**Everything the fixture produces is synthetic and is marked as such.** The run exercises the code paths. The measured figures live in `docs/content/en/findings/index.md` and come from the reference build rather than from here.

## On GitHub: register an SBOM and review on pull requests

The entry point is registration: **registration is the trigger**. The steps below assume the repository is on GitHub with Actions enabled.

1. **Register.** Run the `register-scenario-build` workflow (Actions tab, then Run workflow). It builds the fixture, registers it into `registry/` as a real registration that downstream verifies by digest, commits, and dispatches `assess`. A real build arrives the same way through `extract-and-register.yml`, and any push that adds `registry/builds/**/registration.json` with a non-Actions credential triggers `assess` on its own.

2. **The assessment runs and a pull request opens.** `assess.yml` resolves the last registration in `registry/builds/index.jsonl`, computes the next generation number from `runs/`, and runs `scripts/assess-run.sh`, the identical script the local run uses. The pull request (branch `aaa/assess/<build>-genN`) holds the run's overlay, delta, metrics and summary. Its body is what a reviewer reads: what changed, what needs approval, and what did not survive the gate.

3. **Approve by merging.** Merging the pull request *is* the approval. `review-merge.yml` records every statement that moved toward `not_affected` into `corpus/decisions.jsonl` with its evidence fingerprint, which is the corpus the regression check replays from then on.

4. **Correct by commenting.** Comment on the pull request.

   ```
   improve: identifier_registry: libyaml pkg:github/yaml/libyaml@0.2.5 src_uri_host,license_match
   ```

   `skill-update.yml` routes it (free prose is refused and the refusal is posted back), applies it to the named artefact on a branch `aaa/improve/...`, runs the regression check, and opens an improvement pull request. **Merging that pull request** gives the artefact a new hash and dispatches the next generation (`review-merge.yml`, trigger `skill_update`). Its pull request shows exactly one changed statement, `CVE-2026-11008`, reachable only because the correction became an input.

5. **The weekly schedule** re-assesses when the advisory data has moved. The build has not.

### Repository setup

- Workflow permissions have to be **Read and write**, with **Allow GitHub Actions to create and approve pull requests** enabled, under Settings → Actions → General (`gh pr create` requires it).
- An `aaa-assessment` label is optional. The workflow falls back to no label.
- Real inference is optional. Two transports share one contract, and the runner selects between them in the order below.
  - **the Anthropic API**: the secret `ANTHROPIC_API_KEY`, with the optional variable `AAA_MODEL_L2`.
  - **AWS Bedrock**: the variables `AAA_BEDROCK_ROLE_ARN` (an OIDC-assumable role with `bedrock:InvokeModel`), `AAA_BEDROCK_REGION`, and `AAA_MODEL_L2` and `AAA_MODEL_L3` set to Bedrock model or inference-profile ids (for example `apac.anthropic.claude-…-v1:0`). The ids vary by region and account, so the runner refuses to guess one. The workflow assumes the role through GitHub OIDC, and no long-lived AWS key is stored.

  With neither, the stub runner is used and every inference output is marked `_synthetic`. The loop is real and the judgement is not.
- The workflows were validated structurally: the YAML, the single-line script calls checked by `test_workflow_calls_supply_required_script_arguments`, and every script they call exercised by `scripts/run-scenarios.sh` and the test suite. The Actions layer itself is a thin wrapper and should be smoke-tested once on a fork.

## Locally: one command

```
scripts/run-scenarios.sh
```

It registers the fixture into a scratch registry (`runs/scenario-registry`), runs `scripts/assess-run.sh` for generation 1, simulates the pull-request merge (approval into the corpus) and the `improve:` comment (classify, then registry), and runs generation 2. About ten seconds, offline, with no credentials.

It is deterministic: two consecutive runs produce byte-identical manifests and overlays. `approved_at` is stamped with the current date, so the generation-2 digests move when the date moves; an approval is dated on purpose. The build id is derived from the content of the extraction manifest, which includes the machine-local DL_DIR path, so it is stable per checkout, which is the same property a real extraction has.

## The three cases

**Case 1: a complete exclusion, approved.** `CVE-2026-11001` (openssl) holds no `programFiles`, and its record carries a patch-tagged GitHub commit. The pinned patch names `crypto/pem/pem_lib.c`, and a test file that the path shape excludes. The path exists in the upstream archive, is absent from the compiled-sources index, and the index passes the sanity test.

Five conditions, five passes, and `tools/aaa/gate.py` proposes `not_affected (vulnerableCodeNotPresent)` with `requires_human: true`. Merging the pull request approves it. The kernel CVE (`CVE-2026-11006`, through the `programFiles` route) has the same shape.

**Case 2: a correction becomes an input.** `libyaml` carries a `pkg:yocto` purl only, which reaches no advisory database, so it is unassessed and invisible to the scanner as well. The `improve:` comment adds a registry entry. Generation 2 applies the registry, the content digest of the normalised index changes, the skills input digest changes, the scanner input carries a usable identifier, and `CVE-2026-11008` surfaces as `secondary_only`, one new statement in the delta. Nobody edited a verdict; an input changed and the pipeline re-ran.

**Case 3: what was refused.** Upstream computed `vulnerableCodeNotPresent` for libpam out of a source list that is a flat list of nine fetched artefacts. The gate fails `compiled_sources_enabled` and `index_sanity`, and the record moves to `under_investigation` and never to `not_affected`. It appears in the pull-request body under "did not survive the gate" in both generations.

Alongside these: the VEX suppression (`zlib/CVE-2026-11004`), the labelled union (`both` / `primary_only` / `secondary_only`, never an intersection), the reconciliation causes settled mechanically (a wildcard-vendor CPE and a `+gitAUTOINC` version, both settled before any model), the L2 prose residue (`expat/CVE-2026-11005`, extracted from advisory prose, re-checked by L1, found compiled, so `affected`), and the generation-2 regression check (`verdict: clean`).

## What is stubbed, and how to unstub it

| stubbed | how | the real thing |
|---|---|---|
| inference | `stub_runner.py`, with the output marked `_synthetic` | `scripts/anthropic_runner.py` (`ANTHROPIC_API_KEY`) or `scripts/bedrock_runner.py` (AWS credentials plus `AAA_MODEL_L2` and `L3` as Bedrock ids). In CI, set the secret or the Bedrock variables and assess.yml selects the transport |
| the secondary scanner | the pinned `scan.gen*.json` in the advisory snapshot | run grype over `$RUN/scan-input.spdx2.json`, which every run already exports |
| the build | `scenarios/make_fixture.py` then `scenarios/register_fixture.py` | a real registration from `extract-and-register.yml` |
| the reviewer (locally only) | `scenarios/review.py approve` plus a direct registry update | the pull request itself: merge to approve, comment to correct |

## The state the scenario run owns

A local run uses `runs/scenario-registry` and `runs/scenario-corpus` (both git-ignored) and deletes them at the start, along with `skills/data/identifier-registry/pkg/yocto/core/libyaml.yaml`. That file is case 2's own output, and starting with it present would make that case show nothing. The `libxcrypt` registry entry is repository state and is left alone; it is what makes libxcrypt usable from generation 1. `--keep` skips the cleanup.

On GitHub the state accumulates the way it would in production: `registry/` holds the registrations, `runs/` holds the merged generations, and `corpus/decisions.jsonl` holds the approvals.
