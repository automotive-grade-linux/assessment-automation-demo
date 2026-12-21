#!/usr/bin/env bash
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
# Stages 0-4 on the build machine, by hand. Stops at registration: everything after
# this reads the registry and never a build directory.
#
# This is the path that runs. extract-and-register.yml does the same steps in CI, but
# that needs a runner on the build machine and there is none, so it is disabled.
#
# Where anything is comes from scripts/resolve-build.sh, whose output this consumes.
# Two programs, because reading the build and running the pipeline are two jobs.
#
# Usage: scripts/extract-local.sh <build-dir> <image>
#   env: AAA_SPDX_TOOLS_JAR (required: spdx/tools-java jar-with-dependencies,
#          which validates the normalised document before it is registered),
#        AAA_REGISTRY (default: registry), AAA_ARTEFACT_STORE (optional)

set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

BUILD_ARG="${1:?build directory (TOPDIR) required}"
IMAGE_ARG="${2:?image recipe name required, e.g. core-image-full-cmdline}"
REGISTRY="${AAA_REGISTRY:-registry}"

# Checked before the resolver, which takes minutes: failing at the end for a
# missing jar wastes all of them.
[[ -f "${AAA_SPDX_TOOLS_JAR:-}" ]] || {
    echo "AAA_SPDX_TOOLS_JAR is not a file; the normalised document has to be" \
         "validated before it can be registered" >&2
    exit 1
}

# Captured before it is evaluated, because `eval "$(cmd)"` reports what eval did: a
# failing resolver produces no output, eval succeeds on nothing, and the script would
# carry on with every variable unset.
RESOLVED="$(./scripts/resolve-build.sh "$BUILD_ARG" "$IMAGE_ARG")" || {
    echo "resolve-build.sh could not answer; nothing was extracted" >&2
    exit 1
}
eval "$RESOLVED"

# Stage headings, the same shape assess-run.sh uses. Extraction ran silent, so a
# fifteen-minute stage looked identical to a hung one, and the two slow stages (the
# AUTOREV scan and the per-recipe bitbake parse) are exactly where somebody wonders.
# Each names the program it runs, so what is on screen matches what the docs say.
banner() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(git -C "$REPO" rev-parse --short HEAD)"
RUN="runs/${RUN_ID}"
mkdir -p "$RUN"

# Whether compiled sources were in effect, read back from the build rather than
# taken from the include file: a bbappend or distro config can override it, and the
# gate depends on what happened rather than what was asked for. Runs on an empty
# include file too: the setting can be assigned globally, and the global value is
# the answer for every recipe the file does not name.
touch "$RECIPES" 2>/dev/null || true
# These two are the only stages that need bitbake itself: capture asks
# bitbake-getvar what took effect, and extract asks bitbake-layers and bitbake -e
# for the layer revisions and the AUTOREV resolutions. Everything after them reads
# files.
banner "capture which recipes had compiled sources enabled (tools.yocto.select_recipes)"
./scripts/in-build-env.sh "$BUILD_DIR" \
    python3 -m tools.yocto.select_recipes capture --recipes "$RECIPES" \
    --out "$RUN/enabled.json"

banner "extract what only the build knows: AUTOREV revisions, layers, dirty state (tools.yocto.extract)"
./scripts/in-build-env.sh "$BUILD_DIR" \
    python3 -m tools.yocto.extract \
    --deploy-dir "$DEPLOY" --image "$IMAGE" --machine "$MACHINE" \
    --db-dir "$DB_DIR" --dl-dir "$DL_DIR" --scan-autorev --out "$RUN"

banner "index the compiled sources per component (tools.yocto.sbom_index)"
python3 -m tools.yocto.sbom_index \
    --sbom "$CVE_SBOM" --enabled-vars "$RUN/enabled.json" \
    --out "$RUN/compiled-index.json"

# The build id and the extraction's own timestamp, both from the record extract just
# wrote. The timestamp goes into the document this tool authors, so it is passed in
# rather than read from the clock: same inputs, same bytes.
BUILD_ID="$(python3 -c \
    "import json,sys;print(json.load(open(sys.argv[1]))['build_id'])" \
    "$RUN/extraction.json")"
EXTRACTED_AT="$(python3 -c \
    "import json,sys;print(json.load(open(sys.argv[1]))['extracted_at'])" \
    "$RUN/extraction.json")"

banner "reduce the image SBOM to two artefacts (tools.sbom.normalize)"
python3 -m tools.sbom.normalize \
    --image-sbom "$IMAGE_SBOM" --build-id "$BUILD_ID" \
    --created "$EXTRACTED_AT" \
    --out-index "$RUN/normalized.index.json" \
    --out-spdx "$RUN/normalized.spdx.json"

# The licence evidence, lifted out for the same reason the compiled-source paths are:
# it lives on 775,478 file-level relations that no distributable document should carry,
# and concluding a licence where the declaration is a disjunction needs it. Extraction
# is the only stage that has the image SBOM, so it is the only stage that can write it.
banner "lift the file-level licence evidence out (tools.yocto.license_evidence)"
python3 -m tools.yocto.license_evidence \
    --image-sbom "$IMAGE_SBOM" \
    --out "$RUN/license-evidence.json"

# An SPDX implementation, not our reading of the specification, and before
# registration rather than after: an invalid document must not become a registered
# one. The reduced document only: see tools/sbom/spdx_validate.py.
banner "ask spdx/tools-java whether the reduced document is valid (tools.sbom.spdx_validate)"
python3 -m tools.sbom.spdx_validate \
    --document "$RUN/normalized.spdx.json" \
    --out "$RUN/spdx-validation.json"

# After normalisation, so the component list comes from the normalised index rather
# than from a file nothing produces. Source-only components are provenance records,
# not parts of the product.
banner "list the components an assessment will ask about"
python3 - "$RUN" > "$RUN/components.json" <<'PY'
import json, sys
index = json.load(open(f"{sys.argv[1]}/normalized.index.json"))
print(json.dumps([
    {"name": c["name"], "version": (c["versions"] or [None])[0]}
    for c in index["components"]
    if set(c["purposes"]) - {"source"}
]))
PY
# Expanded PACKAGECONFIG, SRC_URI, HOMEPAGE and LICENSE, read from the build
# because the SBOM records them unexpanded, and read here because the build is
# gone by the time a Skill needs them. One bitbake parse per *recipe* that fetched a
# source, which is 160 rather than one per package, and it also brings back the
# SRCREVs the git listing needs. The slowest stage after the AUTOREV scan. Needs
# bitbake, hence the wrapper.
#
# Outside the run directory on purpose. register copies what it finds there, and a
# copy of this in the registry would be a second, unattested source for values the
# bundle already carries per component, which is the state the evidence bundle
# itself was in until its digest went into the registration.
RECIPE_VARS="$(mktemp -t aaa-recipe-vars.XXXXXX.json)"
trap 'rm -f "$RECIPE_VARS"' EXIT
banner "expand PACKAGECONFIG, SRC_URI and the SRCREVs, one bitbake parse per recipe (tools.yocto.recipe_vars)"
./scripts/in-build-env.sh "$BUILD_DIR" \
    python3 -m tools.yocto.recipe_vars capture \
    --normalized "$RUN/normalized.index.json" \
    --out "$RECIPE_VARS"

banner "build the surface a Skill may look at (tools.yocto.evidence_bundle)"
python3 -m tools.yocto.evidence_bundle \
    --dl-dir "$DL_DIR" --components "$RUN/components.json" \
    --recipe-vars "$RECIPE_VARS" \
    --normalized "$RUN/normalized.index.json" \
    --out "$RUN/evidence-bundle"

# Which CVEs this build carries a patch for, read from the patches while the layer
# checkout still exists. The primary assessment answers this only for the CVEs its
# database knew; a candidate arriving months later needs the same answer, and by then
# there is no checkout to read (docs/content/en/findings/recall.md#patch-named-cves).
banner "read which CVEs this build patches, from the patches (tools.yocto.patch_cves)"
python3 -m tools.yocto.patch_cves \
    --recipe-vars "$RECIPE_VARS" --layers "$LAYERS" \
    --out "$RUN/patched-cves.json"

# What each component put into the product. pkgdata carries it and is gone by the time the
# loop runs, so this is the only stage that can write it. A component that ships a service
# unit cannot claim its code is never reached, and that refusal needs this artefact.
banner "list what each component installed (tools.yocto.installed_files)"
python3 -m tools.yocto.installed_files \
    --pkgdata "$BUILD_DIR/tmp/pkgdata/$MACHINE" \
    --manifest "$DEPLOY/$IMAGE-$MACHINE.rootfs.manifest" \
    --out "$RUN/installed-files.json"

# Same placement and the same reason as the SPDX validator above: an artefact that does
# not match its own schema must not become a registered one. This checks the shape of what
# we wrote, where spdx_validate checks the document against SPDX. Exit 3 means a format
# with no schema, which is a schema to write rather than an artefact to fix.
banner "check the extracted artefacts against schema/ (tools.aaa.schema_check)"
python3 -m tools.aaa.schema_check --bundle "$RUN"

banner "freeze it: registration is both the freeze and the trigger (tools.aaa.register)"
python3 -m tools.aaa.register \
    --extraction "$RUN" --registry "$REGISTRY" \
    --normalized-index "$RUN/normalized.index.json" \
    --normalized-spdx "$RUN/normalized.spdx.json" \
    ${AAA_ARTEFACT_STORE:+--artefact-store "$AAA_ARTEFACT_STORE"}

cat <<EOF

registered ${BUILD_ID} into ${REGISTRY}/

Pushing the registration is what starts the assessment - registration is the
trigger, and a push from a person fires it (a push made with GITHUB_TOKEN does
not, which is why the scenario workflow dispatches instead). ${RUN} is not committed:
runs/ is scratch and re-derivable from the registration.

    git add ${REGISTRY}
    git commit -m "register ${BUILD_ID}"
    git push
EOF
