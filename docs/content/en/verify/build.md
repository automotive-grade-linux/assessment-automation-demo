# Path B: assess a real build

*A Japanese version of this page is at [日本語](../../ja/verify/build/)*

Path B is the procedure that runs from registering a real build to assessing it. Prepare the
build environment and build twice, then finish extraction and registration, and finally make an
advisory snapshot and assess one generation. What to confirm at each step is attached to the
command that performs it. The preparation shared by every path is in [Three paths](index.md).

## Prerequisites

This path runs as far as registration (B-5), the advisory snapshot (B-7) and the
assessment (B-8).

Completing the shared preparation described by [Three paths](index.md) is assumed, which means
that `just` and the Python dependencies are installed and that `just test` passes.

The disk this path needs is larger than for the other paths. Measured on the reference machine,
`build/tmp` was 107 GB after the two passes and `DL_DIR` was 59 GB.

## Steps

### B-1. Prepare the build environment {#b-1-build-environment}

First, install the build host dependencies according to the list below, which targets Yocto 6.0
wrynose. The primary source for that list is the
[Yocto system requirements](https://docs.yoctoproject.org/ref-manual/system-requirements.html).

```bash
sudo apt install -y build-essential chrpath cpio debianutils diffstat file gawk \
    gcc git iputils-ping libacl1 libcrypt-dev locales python3 python3-git \
    python3-jinja2 python3-pexpect python3-pip python3-subunit socat texinfo \
    unzip wget xz-utils zstd
```

With a bitbake-setup layout, initialising the build environment takes the one line below.

```bash
. /workdir/build/init-build-env
```

The directory structure of a layout that carries this init-build-env is the following.

```
workdir/
├── build/          ← TOPDIR. conf/, tmp/ and init-build-env
├── layers/         ← openembedded-core, meta-yocto, bitbake
├── buildtools/
└── config/         ← config-upstream.json, from bitbake-setup
```

Building from plain poky without bitbake-setup takes the three lines below, the last of which
enables the fragment the assessment needs.

```bash
git clone -b wrynose git://git.yoctoproject.org/poky
source poky/oe-init-build-env build-assess
bitbake-config-build enable-fragment core/yocto/sbom-cve-check
```

Include `build-config/aaa-assessment.inc`, which holds the settings a measurement needs in one
place, from `conf/local.conf`.

```bash
cat >> conf/local.conf <<'EOF'
MACHINE = "genericx86-64"
require <checkout>/build-config/aaa-assessment.inc
EOF
```

With a bitbake-setup layout, confirm that the fragment is enabled by reading
`build/conf/toolcfg.conf` for the line below.

```
OE_FRAGMENTS += "distro/poky-altcfg machine/genericx86-64 core/yocto/sbom-cve-check"
```

### B-2. Two checks before the build {#b-2-two-checks-before-the-build}

Where either of these two does not hold, a build that succeeds is still unusable for a
measurement.

First, confirm that the revision of the vulnerability database is pinned.

```bash
bitbake -e core-image-full-cmdline | grep -i '^SRCREV.*AUTOREV' || echo "all pinned"
```

The pinning holds where the last line of this command outputs `all pinned`. Because the
fragment overrides to `AUTOREV` by default, what pins them is a pair of lines in
`build-config/aaa-assessment.inc`, namely `SBOM_CVE_CHECK_CVELIST_SRCREV` and
`SBOM_CVE_CHECK_NVD_SRCREV`. Updating a database is carried out by editing those two lines of
that file.

Next, confirm that the output of compiled sources is enabled.

```bash
bitbake-getvar --value SPDX_INCLUDE_COMPILED_SOURCES   # 1
```

Compiled sources are enabled where this command outputs `1`. Because the two settings are
coupled, the value of `SPDX_INCLUDE_SOURCES` must not be used for this check.
[The compiled-sources setting](../findings/compiled-sources.md#two-settings-coupled)
states the reason.

### B-3. Build in two passes {#b-3-two-passes}

Run the first pass with a still empty `conf/aaa-compiled-recipes.inc` in place.

```bash
touch conf/aaa-compiled-recipes.inc
bitbake core-image-full-cmdline
```

Select the recipes that get compiled sources from the output of the first pass. Because the
result of that first pass is what decides the selection, which recipes to select is never
guessed.

```bash
DEPLOY=$(bitbake-getvar --value DEPLOY_DIR_IMAGE)
IMAGE=core-image-full-cmdline; MACHINE=genericx86-64
cd <checkout>
python3 -m tools.yocto.partition \
    --cve-yocto  "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.sbom-cve-check.yocto.json" \
    --recipe-vex "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.vex.json" \
    --image-sbom "$DEPLOY/${IMAGE}-${MACHINE}.rootfs.spdx.json" \
    --run-id pass1 --out runs/pass1/assessments.jsonl

python3 -m tools.yocto.select_recipes select \
    --assessments runs/pass1/assessments.jsonl \
    --out "$BUILDDIR/conf/aaa-compiled-recipes.inc" --limit 25
```

As a guide to the scale of the selection, on `core-image-minimal` 10 of the 110 shipped
components were selected.

Run the second pass with the generated list in place, and then wait for it to finish.

```bash
bitbake core-image-full-cmdline
```

### B-4. Record `.env` and put the validator in place {#b-4-env-and-validator}

Record `.env`, which holds the answers about this machine, interactively with the command
below. The prompts ask for the build tree, the image to assess, and where the validator jar is
kept, which are recorded under the names `AAA_BUILD_DIR`, `AAA_IMAGE` and `AAA_SPDX_TOOLS_DIR`
in that order. Because those three are answers about this machine, they are recorded in the
shape of `.env.example` and never committed.

```bash
just init
```

Install Java 11 or later, which is what runs the validator jar.

```bash
sudo apt install -y openjdk-11-jre     # Ubuntu 22.04
java -version                          # a line like openjdk version "11.0.32"
```

Fetch the validator jar used for SPDX validation with the command below.

```bash
just validator
```

The output expected when this command succeeds is the two lines below.

```
/home/you/.local/share/spdx-tools/tools-java-2.0.7-jar-with-dependencies.jar: OK
SPDX Tool Version: 2.0.7; Specification Version: 3.0.1; License List Version: 3.28.0
```

The `OK` on the first line gives the result of the sha256 comparison, and the second line shows
that the jar actually runs. Because the URL and the expected digest are in the justfile, what
`.env` holds is only the location. `AAA_SPDX_TOOLS_JAR` is passed by `just extract`, so there
is no need to export it yourself.

Putting the jar in `/tmp`, which a reboot clears, makes the next extraction fail because it
cannot find the jar.

### B-5. Extract and register {#b-5-extract-and-register}

Before going on to this step, wait for the second pass started in B-3 to complete.

Confirm the result of the resolution on its own first, with a command that only reads and
records nothing.

```bash
just resolve
```

The output this command resolves looks like the example below.

```
BUILD_DIR="/workdir/build"
IMAGE="core-image-full-cmdline"
MACHINE="genericx86-64"
DEPLOY="…/build/tmp/deploy/images/genericx86-64"
DL_DIR="/data/downloads"
LAYERS="…/layers/openembedded-core/meta …/meta-yocto/meta-poky"
DB_DIR="…/build/tmp/deploy/sbom-cve-check/databases"
IMAGE_SBOM="…/core-image-full-cmdline-genericx86-64.rootfs.spdx.json"
CVE_SBOM="…/core-image-full-cmdline-genericx86-64.rootfs.sbom-cve-check.spdx.json"
RECIPES="…/build/conf/aaa-compiled-recipes.inc"
PER_RECIPE_ASSIGNMENTS="1"
```

What to confirm in this output before going further is the following.

- `BUILD_DIR` descends into `build/` even when the root of the workspace is passed
- `DB_DIR` points at `sbom-cve-check/databases`
- `PER_RECIPE_ASSIGNMENTS` is 1

The two names are close enough to confuse, although `sbom-cve-check-db` never appears on the
`DB_DIR` line. Where `PER_RECIPE_ASSIGNMENTS` is 0, the second pass of B-3 has not run yet.

To resolve something other than the values written in `.env`, pass the build tree and the image
as arguments. Because the values carry quotes, use `eval` rather than `cut` even to read one of
them.

```bash
just resolve /path/to/workspace core-image-minimal
eval "$(./scripts/resolve-build.sh "$WS" core-image-minimal)"; echo "$DB_DIR"
```

Where it stops with `SBOM_CVE_CHECK_DEPLOY_DB_DIR is not defined`, the fragment has been
disabled, so check `OE_FRAGMENTS` in `build/conf/toolcfg.conf`.

Run the steps from extraction to registration with the command below. It takes about ten
minutes in total, which divides into about three minutes to walk `AUTOREV` and about seven to
capture the recipe variables.

```bash
just extract
```

The recipe variables are captured by running `bitbake -e` once per component, because the SBOM
carries them unexpanded. That capture cannot be run once the build is gone.

Confirming the result of the extraction with the command below prints every CLI that was run,
one per line, so any figure worth confirming can be re-derived by repeating that line.

```bash
just check-extract-result             # the last run
```

This command takes an argument naming either a run or a registered entry. Because no run
remains after `just clean`, name the registered entry instead.

```bash
just check-extract-result registry/builds/<build id>
```

The output separates into a report and a verdict, so do not read the two mixed together.

| Kind | Content |
|---|---|
| Report | Values for a person to read: the database revisions, the component count, how many carry compiled sources, the size after normalisation, the count of upstream SBOM repairs, and the evidence bundle breakdown |
| Verdict | What a machine can decide. It exits non-zero if something does not agree |

The report from the reference machine gave 771 components, 231 of those 771 carrying compiled
sources, 1.8M after normalisation, and an evidence bundle of 81 manifests / 522 not fetched /
81 with recipe variables. Because these values move per build, they are not treated as expected
values for a confirmation.

The items the verdict checks mechanically are the following.

- the document is valid SPDX
- recipe variables were captured for every component that has a manifest
- the build is registered
- `registration_digest` recomputes to the same value

A recipe variable that could not be captured is recorded as `null` rather than as a value
meaning "configures nothing", so it cannot support a `not_affected`. Because reading back the
value recorded in the file is no verification at all, the digest is recomputed with
`tools.aaa.register.digest_for`.

The `default` key of `enabled.json` holds `SPDX_INCLUDE_COMPILED_SOURCES` as the base
configuration had it.

Run the same command once more to confirm that re-registering identical content is a no-op.

```bash
just extract
# a10555c9a3c6b520 already registered with identical content
```

Commit `registry/`, which is tracked, whereas `runs/` is untracked and therefore stays out of
the commit. That this push is the trigger for the assessment is described by
[Registration is the trigger](github.md#c-1-registration-is-the-trigger) on path C.

```bash
just registry      # what is registered
git add registry && git commit -m "register $(jq -r .build_id $RUN/extraction.json)"
```

### B-6. Check the SPDX validation {#b-6-spdx-validation}

Because validation runs inside `just extract`, directly after normalisation and before
registration, confirm that the log carries the two lines below.

```
SPDX Tool Version: 2.0.7; Specification Version: 3.0.1; License List Version: 3.28.0
  runs/<id>/normalized.spdx.json: valid
```

Read the verdict that the registration digest covers, together with the count of repairs to
upstream defects.

```bash
jq -c 'del(.document.sha256, .validator.jar_sha256)' $RUN/spdx-validation.json
jq .upstream_repairs $RUN/normalized.index.json
```

`spdx-validation.json` holds the sha256 of the jar and of the document. A missing jar makes the
run fail rather than count as a skip, because a run that quietly did not validate must not look
like one that passed. The repair counts before and after are held authoritatively by
[Three layers of validation](../sbom/validation.md#upstream-repairs).

Running the validation alone by hand with the command below, without going through the
extraction, also works.

```bash
python3 -m tools.sbom.spdx_validate --document $RUN/normalized.spdx.json --out /tmp/verdict.json
```

The limits of what this validation guarantees have to be understood. Because only the
normalised document is validated, the image SBOM itself is not (a gigabyte, 1.6 million
elements, and no result after 30 minutes on a 40 GB heap). For instance, tools-java 2.0.7
reports an invalid licence expression as valid. What this step guarantees reaches only as far as "the
document can be read as SPDX", and it cannot replace the checks in `normalize.py` themselves.
Those limits are described in detail by
[Three layers of validation](../sbom/validation.md#what-the-validator-does-not-check).

### B-7. Make the advisory snapshot {#b-7-advisory-snapshot}

Because a snapshot is named by date, its content is never changed once it has been made.

Grype, which serves as the scanner, is installed once only across the whole of this path.

```bash
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh \
    | sh -s -- -b "$HOME/.local/bin"
grype version                          # verified at 0.117.0
```

Making the snapshot with the command below takes about five minutes.

```bash
just advisory-snapshot <build id>
```

The database location is asked of `resolve-build.sh`, although recording `AAA_DATABASES` in
`.env` or passing it as the second argument both work. The date given to the snapshot itself
can be passed as the third argument.

```bash
just advisory-snapshot a10555c9a3c6b520 /path/to/databases 2026-08-31
```

Confirm the content of the snapshot that was made with the command below.

```bash
jq -c '{snapshot, synthetic, queue, sources}' \
    registry/advisory/<date>/<build-id>/snapshot.json
```

In the example output below, the point is that `guarantee` differs per source.

```
{"snapshot":"2026-08-26","synthetic":false,
 "queue":{"cves":"20556","residual":"551"},
 "sources":{"epss":{…,"guarantee":"dated_publication"},
            "kev":{…,"guarantee":"mirrored_copy"},
            "cvss":{…,"guarantee":"covered_by_advisory_pin"}}}
```

The source of each part the snapshot holds, and whether it needs the network, are the
following.

| File | Source | Network |
|---|---|---|
| `cves.txt`, `unpatched.json`, `advisories.json`, `cve-records/` | the registration, and the database the build pinned | not needed |
| `epss.csv` | the dated file from FIRST | needed |
| `kev.json` | CISA KEV | needed |
| `scan.gen1.json` | Grype | needed (to fetch the database) |
| `patch-corpus/` | the fix commit | needed |

CVSS comes from nvd-fkie because the CVE List V5 record often carries no metrics. `synthetic`
is false for real data and true for a scenario fixture, so only the false ones enter the
automatic selection.

### B-8. Run the assessment {#b-8-assess}

Assessing one generation with the command below completes in about a minute, even on real data.

```bash
just assess <build id>
```

Because it resolves the generation number, the advisory snapshot to use and the previous
generation's overlay before calling `assess-run.sh`, the output goes to
`runs/<build id>-gen<N>/`.

The set of commands that confirms the result of the assessment is the following.

```bash
R=runs/<build id>-gen1
jq -c '.entry_states, .upstream_status, .gate_outcomes, .proposals' $R/metrics.json
jq -r '.labels' $R/../*/crosschecked.jsonl 2>/dev/null || true   # in the crosscheck section of the log
ls $R/delta | wc -l                        # one file per statement
sed -n '1,20p' $R/summary.md
```

## Confirmation

The main keys of `metrics.json` that the review judgement uses are the following.

- `entry_states` is the count per kind of upstream claim. The values are defined in
  [Vocabulary](../reference/vocabulary.md)
- `gate_outcomes` is the count per completeness-gate result. `fail` is how many upstream
  `not_affected` verdicts were refused; `incomplete` is how many could not be decided because
  there was no affected-file set
- `proposals` is the count per proposed status. A `not_affected` without the full evidence
  set and a human approval never becomes a proposal
- `release.json` reads `release_with_declared_open_items` when no unapproved
  `not_affected` remains

This procedure page holds none of the figures expected at a confirmation. The gate counts for
the reference build are held authoritatively by
[What the gate refused](../findings/gate.md#reference-build-outcomes), and the proposal and
label counts for one generation are held authoritatively by
[One generation end to end](../findings/generation.md). Fixing a figure into a procedure page
leaves two places to drift apart once the basis moves.

The `delta` directory holds one file per statement, because that keeps the diff on a pull
request readable as a list of judgements.

Attach the run id and the manifest digest when a figure is shown outside this repository. Where
the basis assessed is not the reference build, attach the identifier of that basis as well.
