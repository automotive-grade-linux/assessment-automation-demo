# Path C: approve on GitHub

*A Japanese version of this page is at [日本語](../../ja/verify/github/)*

This page gives the steps that show approval happening on a pull request. Path C starts from a
push to a remote, and once registration is confirmed as the trigger, approval and corrections
are both watched as they happen on the pull request. Checking that no route edits a verdict
directly is the point of this path.

## Prerequisites

This path requires a remote, so a local checkout on its own cannot show it.

It assumes a repository whose `main` is protected, because that protection is what makes both
the import and the assessment log arrive on a pull request.

The authoritative page for the repository settings is [Repository settings](repository.md), so
this page only counts what those settings enable.

## Steps

### C-0. Push to the remote {#c-0-push}

Before pushing, use the command below to check whether the tree is in a state fit for the
remote.

```bash
just preflight
```

The things this command checks before a push are the following.

- the tests pass
- the working tree is clean
- nothing in the registry names a person or a machine
- no file left by the repository template is in the tree

The registry is committed, so anything that gets into it is permanent once pushed. The
permanence has caused real trouble in this repository, in the form of a workstation hostname
that amounts to a person's name, and of a large blob that stays in the repository history even
after the file is gone.

Where the remote already has commits, bring them into the local checkout with the commands
below.

```bash
git remote add origin <remote>
git fetch origin
git merge --allow-unrelated-histories origin/main   # if the histories are unrelated
```

That merge brings in whatever the remote already held, which includes files the repository
template put there, although this project reads none of them. The files need sorting: keep
only what is actually used, and delete the rest as the outcome of a decision. A file that
arrived with the repository is no reason to keep it.

Once the import is done, push a branch and open a pull request.

```bash
git switch -c import
git push -u origin import
gh pr create --base main --title "Import the assessment pipeline"
```

A protected `main` cannot be pushed to directly, so every change from here on goes through a
pull request. Because the author of a pull request cannot approve their own, a merge needs the
approval of one other person.

The merge runs `assess.yml`, although the `paths` filter that triggers that run is not
evaluated by GitHub on a push that changes more than a few hundred files, so the first large
push that brings in `registry/` does not start it. In that case it is started explicitly
with `gh workflow run assess.yml -f trigger=new_build`. The filter works in normal operation
because registering one build stays within tens of files.

### C-1. Confirm that registration is the trigger {#c-1-registration-is-the-trigger}

Dispatching `register-scenario-build` commits `registry/` to the default branch and then
dispatches `assess`.

A push made with `GITHUB_TOKEN` does not start a push trigger, which is why this workflow
dispatches the assessment explicitly. Path C can be shown with synthetic data because the
registration of that data runs the same chain of scripts as a real build's registration.

### C-2. Confirm that approval happens on a pull request {#c-2-approval-on-a-pull-request}

The `assess` run that receives the registration opens a pull request titled
`assessment: <build> generation 1`.

Confirm that the body of that pull request is assembled from the delta and from
`metrics.json`. The assembling is done by `tools/aaa/pr_body.py`, which composes the body in
an order that departs from the order of a report. Because the order follows the judgement
instead, what a reviewer reads first comes at the front.

### C-3. Confirm that corrections are inputs {#c-3-corrections-are-inputs}

Place a comment of the following form on the pull request.

```
improve: identifier_registry: libyaml pkg:github/yaml/libyaml@0.2.5 src_uri_host,license_match
```

`skill-update` opens a correction pull request and then reports back on the original one.

Check a comment that falls outside routing in the same way.

```
please fix the libyaml thing
```

The reason comes back on the pull request and then the job fails. Because letting a misrouted
correction through makes it reappear later as a recurrence and destroys the measurement of
convergence, guessing from prose is refused at this point.

The consequence of a merge divides on which pull request was merged. If the correction pull
request is merged, `review-merge` dispatches the next generation. Where the assessment pull
request is merged instead, `review-merge` records the approval into `corpus/decisions.jsonl`
and `registry/`, and opens a pull request from the `aaa/approved/<run>` branch to main.

The reason for not pushing directly is that a protected main refuses it. The result is a state
where the approval is recorded inside the run and nothing carries it across. The protection is
the repository's own decision, and the workflow side does not work around it.

### C-4. Configure the repository {#c-4-repository-settings}

The settings that decide whether the loop runs are the following.

- Actions can create and approve a pull request
- the default permission for Actions is write
- the runner can reach the repository
- Pages is enabled, if a site is wanted

What decides whether inference runs is two variables and one secret. Each of those items, and
what happens when one is unset, is stated by [Repository settings](repository.md#variables),
so read that section before expecting a workflow to work.

The order in which `assess.yml` selects a transport is the following.

1. Where an Anthropic API key is set, that key is used
2. Otherwise Bedrock is used, with the bearer token where one is set and with the role in
   `AAA_BEDROCK_ROLE_ARN` assumed where no bearer token is set
3. Where neither of those is configured, the stub is used

A stub answer cannot be told apart from "the model found nothing", so set either the API key or
Bedrock whenever real data is being measured.

## Confirmation

Confirm that no route anywhere edits a verdict directly. An approval is recorded into the run
and a correction arrives as an input, so no workflow holds a command that rewrites a verdict
value.

The table of settings is in [Repository settings](repository.md), so this page does not
duplicate it.
