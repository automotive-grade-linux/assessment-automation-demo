# Repository settings

*A Japanese version of this page is at [日本語](../../ja/verify/repository/)*

This page lists the variables and secrets the workflows read, the settings that sit outside
those variables, and what happens when each one is unset. The steps for path C are in
[Approve on GitHub](github.md).

## The division of labour with `.env` {#scope}

`.env` holds the answers about one machine: where the build tree is, which image to
assess, and where the validator jar is kept.

This page answers the other half, which is what the GitHub repository needs before a workflow
does anything useful, so none of what it lists is required in order to push.

Every variable in the table below has a defined behaviour when it is absent, so none of them
falls back to a default in silence. The table serves to work out what a choice to leave
something unset is in fact selecting.

Setting one of them takes `gh variable set NAME --body value` for a variable and
`gh secret set NAME` for a secret. Both live under Settings → Secrets and variables →
Actions.

## Variables {#variables}

| Name | Read by | When unset |
|---|---|---|
| `CI_RUNNER` | `runs-on` of every job | If the organisation enables an IP allow list, a GitHub-hosted runner fails `actions/checkout` with a 403. In that case set the label of a self-hosted runner inside the allowed network. The workflows write `runs-on: ${{ vars.CI_RUNNER || 'ubuntu-latest' }}`, so a GitHub-hosted runner is used when the variable is not set. A label nobody provides raises no error and sits in the queue for ever, so set the label of a runner that always exists |
| `AAA_MODEL_L2` | `assess.yml`. For the procedural Skills | On the Anthropic transport it falls back to `claude-haiku-4-5`. On Bedrock it **fails on purpose**. Model ids and inference-profile ids vary by region and account, and an id is a frozen input, so an invented one corrupts the record |
| `AAA_MODEL_L3` | `assess.yml`. For the reasoning Skills | The runner's own default applies (`claude-opus-5` on the Anthropic API). On Bedrock most models are inference-profile only, so the id usually looks like `us.anthropic.claude-opus-5` |
| `AAA_BEDROCK_ROLE_ARN` | `assess.yml`. To assume a role over OIDC | With no bearer token either, Bedrock is not used and the workflow falls back to the stub runner |
| `AAA_BEDROCK_REGION` | `assess.yml`. Read as `AWS_REGION` | On the role path the runner refuses. Bedrock is regional, and the region decides which model ids exist |

A Bedrock id is a string that looks like `us.anthropic.claude-haiku-4-5-20251001-v1:0` or
`global.anthropic.claude-opus-5`.

On the `AAA_BEDROCK_ROLE_ARN` path, the OIDC trust relationship has to be created on the AWS
side in addition to the GitHub settings. Those settings let the workflow declare
`id-token: write` and assume the role, although the assume fails unless that role trusts this
repository's OIDC subject.

A self-hosted runner needs the GitHub CLI (`gh`) installed on the machine, because the
assessment and correction workflows call `gh pr create`, `gh pr comment` and
`gh workflow run`. The commands come with a GitHub-hosted runner and are absent from a
self-hosted one.

The validator jar has no variable, because this repository holds no extraction workflow.
Validation runs on the build machine at extraction time, whereas the assessment reads the
verdict the registration carries, so CI never runs the validator again.

## Secrets {#secrets}

| Name | Read by | When unset |
|---|---|---|
| `ANTHROPIC_API_KEY` | `assess.yml`. Scoped to the step that runs a Skill | Bedrock if a role or a bearer token is set, otherwise the stub runner. **This is not a failure.** The loop runs end to end with zero secrets and records its own output as synthetic |
| `AWS_BEARER_TOKEN_BEDROCK` | `assess.yml`. The other Bedrock credential | With `AAA_BEDROCK_ROLE_ARN` set, a role is assumed over OIDC. Without it, the stub |
| `GITHUB_TOKEN` | every workflow | Actions provides it. Set nothing. A push made with it does not start another workflow, so the scenario workflow does not rely on a push and dispatches the assessment explicitly |

The transport is selected in this order: the API key, then Bedrock (bearer token,
otherwise the role), then the stub. The selection is recorded into the manifest, because
inference admits replay alone. The same output cannot be re-derived by calculation, so the
model identifier is the only thing that gives a replay its meaning.

## Settings that sit outside the variables {#not-variables}

### GitHub Pages

Under Settings → Pages → Build and deployment, select **Deploy from a branch**, with the
branch **gh-pages** and the folder **/ (root)**.

`pages.yml` pushes the built site to that branch, so the first run is what creates the branch.
Because Enterprise Server has no artifact v2 API, no deployment action that requires one is
used. The workflow also needs no deployment address, because the site is built with relative
links.

### Actions permissions

Settings → Actions → General → Workflow permissions must allow read and write, because the
assessment commits what a reviewer looks at to a branch and opens a pull request.

Each workflow declares the narrower set it needs (`contents: write`,
`pull-requests: write`, and `id-token: write` for OIDC). The repository setting fixes a
ceiling, which means it grants no permission on its own.

### The build machine

Extraction requires a Yocto build tree, `bitbake`, `DL_DIR` and the CVE databases, so this
repository carries it as no workflow and it runs where those are. The steps are
in [Assess a real build](build.md#b-5-extract-and-register).

If extraction is added as a workflow, enable it only on a self-hosted runner with a label
such as `[self-hosted, yocto]`. The label then amounts to the whole of the access control.

### Optional

Where reviewers want to filter the assessment pull requests, use a label named
`aaa-assessment`. Because no workflow reads that label, no workflow applies it either. The
label has to exist before it is used, and a failed application looks like a broken run.

## On a public repository {#public-repository}

Three of the workflows react to something an outside person can create, for example a pull
request from a fork or a comment on an issue. The conditions they fire on are treated as
part of the settings rather than as a YAML detail.

**Set the runner variable to the label of a GitHub-hosted runner.**
In `tests.yml`, which runs on `pull_request`, a pull request from a fork runs that fork's code
on the runner pool this variable names. Because only a GitHub-hosted runner is safe to use on
a public repository, using an organisation pool is an exception to make after deciding how a
fork is handled.

**Only someone who could already push can name a correction by path.**
Because `skill-update.yml` fires on `issue_comment` and holds `contents: write`, a body
beginning with `improve:` is not enough on its own. The condition requires the commenter's
`author_association` to be `OWNER`, `MEMBER` or `COLLABORATOR`. Where the comment comes from
anyone else, the job itself does not run. Such a comment is not recorded even as a failed job,
so nothing appears in the list of runs.

**An approval is recorded only from a branch of this repository.**
`review-merge.yml` requires that the pull request is merged and that the head branch belongs
to this repository. Because a fork can also create a branch whose name begins with
`aaa/assess/`, the event fires regardless.

**The model credentials sit in a range a fork cannot reach.**
The `assess.yml` workflow that reads them fires on a push to the default branch or on a manual
dispatch. The two triggers are both out of reach for a pull request from a fork.

**Pages publishes the measurements.**
With Pages enabled, the figures, run ids and manifest digests in `docs/` are published as they
stand. That is the intent in this repository, whereas on a repository whose registry holds a
customer's build, whether to publish them is decided first.

## What belongs in the repository rather than in a setting {#in-the-repository}

| Path | Reason |
|---|---|
| `registry/builds/<id>/` and `registry/builds/index.jsonl` | Because registration is the trigger. The assessment resolves the last non-synthetic build from the catalogue and reads the entry by digest |
| `registry/advisory/<date>/<build-id>/` | Because the assessment stops unless a snapshot **derived for that build** exists. A snapshot holds the scanner output for that build and the derived set of CVEs. Build it on the build machine with `just advisory-snapshot <build-id>` and commit it |
| `corpus/decisions.jsonl` | Not needed in advance. `tools/aaa/regress.py` creates the file and the directory at the first approval |

## Check before running anything {#preflight}

```bash
gh variable list                       # what is set
gh secret list                         # names only. The values cannot be read
gh workflow list                       # every enabled workflow
gh run list --limit 5                  # what the last push actually ran
```

The first push runs `tests.yml`, and it also runs `pages.yml` where `docs/**` changed. The
assessment runs once a registration reaches the default branch. These aside, every other
workflow is arranged not to start by itself.
