# Three paths

*A Japanese version of this page is at [日本語](../../ja/verify/)*

The claims in this repository can be checked by hand along three paths: path A runs the loop
offline, path B assesses a real build, and path C approves on GitHub. The page says what each
path establishes and where each one stops, and then states the preparation all of them share.
The steps of each path are on that path's own page.

## Prerequisites

| Path | What you need | Time | What it establishes |
|---|---|---|---|
| A: [run the loop offline](offline.md) | nothing | 1 minute | The assessment loop completes one turn, from registration to the next generation. Synthetic fixtures check it case by case |
| B: [assess a real build](build.md) | a Yocto build machine, Grype | hours | A real build can be registered and assessed, from the configuration to the overlay |
| C: [approve on GitHub](github.md) | a repository to push to | 10 minutes | Approval happens on a pull request |

Start with path A where this is the first time you check this repository. If you have a build
machine, start with B-1 to B-3 of path B first, then check path A while the build runs.

The Yocto build environment, `.env`, Java and the validator jar are needed on path B alone, so
path A runs without `.env` present. All four are prepared in B-1 and B-4 of path B.

What to set on the repository is in [Repository settings](repository.md), the design reasons
are in `AGENTS.md`, and what each file does is in [tools and skills](../reference/files.md).

The measurements and their denominators are held authoritatively by
[Bases and denominators](../findings/index.md).

Quote a figure outside this repository with its run id and its manifest digest, whichever of
the three paths produced the output.

## Steps

### Install the tools {#tools}

```bash
sudo apt install -y python3-pip jq git                       # Ubuntu 22.04
curl --proto '=https' --tlsv1.2 -sSf https://just.systems/install.sh \
    | sudo bash -s -- --to /usr/local/bin                    # just
just --version                                               # verified at 1.42
```

The installation is done once the last line prints the version of `just`. These steps are
verified at 1.42, although on Ubuntu 24.04 and later `apt install just` installs it as well.

### Install the Python dependencies {#python}

```bash
cd <checkout>
python3 -V                             # 3.10 or later. CI uses 3.12
pip install -r requirements.txt        # ijson, PyYAML, pytest
```

The dependencies these steps install are ijson, PyYAML and pytest, the Python needed to run
them is 3.10 or later, and the version CI runs the tests on is 3.12.

### Make the tests pass {#test}

```bash
just test   # every test must pass (the count moves as tests are added and merged)
```

The count moves as tests are added and merged, so the judgement of whether every test passed
uses the result alone. If even one test fails, stop there until the cause is fixed.

The tests pin the invariants one at a time, so a failure means the design moved. Where this is
read as a broken helper and the work continues, the moved design stays in place.

### Check the commands {#commands}

```bash
just               # the list, and what each recipe is for
```

Read the list of available commands and what each one is for. The descriptions are the doc
comments on the recipes themselves, so the list cannot drift from the recipes.

## The steps of each path

- Path A is in [run the loop offline](offline.md)
- Path B is in [assess a real build](build.md)
- Path C is in [approve on GitHub](github.md)
