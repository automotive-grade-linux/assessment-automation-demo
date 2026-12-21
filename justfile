REPO := "assessment-automation"

# This file is an interface and holds no logic. Every recipe is one call to one
# script that does one thing, and each of those runs on its own without just.
# Logic here would be logic nothing tests, and nobody could run it from a build
# machine with no task runner installed.
#
# Machine-specific values are not here either. Where a build tree sits, which
# image to assess and where the validator jar lives differ per machine and per
# person, and one machine's answers in a tracked file means everyone else edits it
# to run anything. They come from .env, which is not committed; `just init` writes
# it and .env.example documents it.
set dotenv-load := true

BUILD_DIR := env_var_or_default("AAA_BUILD_DIR", "")
IMAGE := env_var_or_default("AAA_IMAGE", "")
SPDX_TOOLS_DIR := env_var_or_default("AAA_SPDX_TOOLS_DIR", "")

# Project facts rather than machine ones, so these do belong in a tracked file:
# everyone has to validate against the same tool, and the digest is what makes
# "the same tool" checkable a year from now.
SPDX_TOOLS_VERSION := "2.0.7"
SPDX_TOOLS_SHA := "bf99a8b2ffbea238c1451c6b4be568870f18b4aac93d0dbff755f2b0b7ce43f3"
SPDX_TOOLS_URL := "https://repo1.maven.org/maven2/org/spdx/tools-java/" + SPDX_TOOLS_VERSION + "/tools-java-" + SPDX_TOOLS_VERSION + "-jar-with-dependencies.jar"
SPDX_TOOLS_JAR := SPDX_TOOLS_DIR / "tools-java-" + SPDX_TOOLS_VERSION + "-jar-with-dependencies.jar"

# The OpenVEX reference implementation, pinned the same way and for the same
# reason. The digest is the one openvex/vexctl publishes in vexctl_checksums.txt
# for this release; the binary is 102 MB, so AAA_VEXCTL_DIR keeps it out of the
# repository like the jar.
VEXCTL_DIR := env_var_or_default("AAA_VEXCTL_DIR", env_var("HOME") / ".local/share/vexctl")
VEXCTL_VERSION := "0.4.4"
VEXCTL_ASSET := "vexctl-linux-amd64"
VEXCTL_SHA := "d315e2778af88b999ad4bba30a08aa2677ed701638e16c341b6d57b43c1e064d"
VEXCTL_URL := "https://github.com/openvex/vexctl/releases/download/v" + VEXCTL_VERSION + "/" + VEXCTL_ASSET
VEXCTL_BIN := VEXCTL_DIR / VEXCTL_ASSET

# color
CIAN := '\e[36m'
BOLD := '\e[1m'
END := '\e[m'

# Show the recipes and what each one is for
help:
  #!/bin/bash
  set -euo pipefail
  echo -e "{{BOLD}}Verifying Yocto's CVE triage, one recipe at a time.{{END}}"
  echo -e "Three paths: A offline, B from a real build, C on GitHub."
  echo -e "docs/content/en/verify/index.md says what each one establishes and where each one stops."
  echo -e ""
  # The descriptions are the doc comments on the recipes, so there is one copy of
  # each rather than a block here that drifts from them.
  just --list --unsorted

# Write .env interactively: build tree, image, validator location
init *args:
  ./scripts/init-env.sh {{args}}

# Run the invariant tests
test:
  python3 -m pytest tests/ -q

# The mechanical sweep: every tool imports, has --help, is documented and tested; Skill
# frontmatter; script shebang, pipefail and execute bit; retired denominators; dead links
audit:
  python3 tests/audit.py

# Write the licence header into a source file that has none. .nwa-config.yaml says what
# the header is and which files carry one; a file that has one already is left alone
license-headers:
  nwa config

# Fail on a source file whose licence header is missing or does not match the template
license-check:
  nwa config -c check

# Describe a registered build as a bundle: elements, digests, and what it cannot answer
bundle entry:
  python3 -m tools.aaa.bundle --entry {{entry}} --out -

# Check what we wrote against schema/: 0 conforms, 1 violates, 3 a format with no schema.
# Takes a directory - a registry, a registry entry, or a run whose extraction just finished
conformance-check dir="registry":
  python3 -m tools.aaa.schema_check --bundle {{dir}}

# Path A: the scenario tests - the whole loop offline, on the synthetic fixture
scenarios:
  ./scripts/run-scenarios.sh

# Fetch the pinned SPDX validator and verify its digest
validator:
  ./scripts/fetch-validator.sh {{SPDX_TOOLS_JAR}} {{SPDX_TOOLS_URL}} {{SPDX_TOOLS_SHA}}

# Fetch the upstream archives a Skill may read source from, refusing any that is not
# the one the registration recorded. For a machine that never had the build's DL_DIR.
sources run_dir cache:
  ./scripts/fetch-sources.sh {{run_dir}} {{cache}}

# Fetch the pinned openvex/vexctl binary and verify its digest
vexctl:
  ./scripts/fetch-vexctl.sh {{VEXCTL_BIN}} {{VEXCTL_URL}} {{VEXCTL_SHA}}

# Restate a run's overlay as OpenVEX, then check it: ours, vexctl's, a consumer's
openvex run_dir:
  AAA_VEXCTL={{VEXCTL_BIN}} ./scripts/openvex.sh {{run_dir}}

# Record a run's approved OpenVEX document into the registry, under its generation
register-vex run_dir approved_by:
  ./scripts/register-vex.sh {{run_dir}} {{approved_by}}

# Serve the review application on localhost: registry, SBOM, VEX, triage queue
review *args:
  ./scripts/serve-review.sh {{args}}

# Walk the pipeline in 18 steps: every command printed before it runs, with its output
walkthrough *args:
  ./scripts/walkthrough.sh {{args}}

# Print what the build says about itself, and extract nothing
resolve build_dir=BUILD_DIR image=IMAGE:
  ./scripts/resolve-build.sh {{build_dir}} {{image}}

# Path B: stages 0-4 on the build machine, ending at registration
extract build_dir=BUILD_DIR image=IMAGE:
  AAA_SPDX_TOOLS_JAR={{SPDX_TOOLS_JAR}} ./scripts/extract-local.sh {{build_dir}} {{image}}

# Check what extract produced: prints each command it runs, fails if unassessable
check-extract-result *args:
  ./scripts/check-extract-result.sh {{args}}

# Build one dated advisory snapshot for a registered build (EPSS, KEV, CVSS, Grype)
advisory-snapshot build_id databases=env_var_or_default("AAA_DATABASES", "") date="":
  ./scripts/build-advisory-snapshot.sh {{build_id}} {{databases}} {{date}}

# Assess a registered build against the newest snapshot; stub inference by default
assess build_id trigger="new_build":
  ./scripts/assess-local.sh {{build_id}} {{trigger}}

# Ask the integrated-assessment Skill about the packages worth looking at, N at a time
assess-packages run_dir limit="3":
  ./scripts/assess-packages.sh {{run_dir}} {{limit}}

# The 2026 CISA minimum element coverage of what is registered, with denominators
coverage:
  ./scripts/show-coverage.py

# Ask spdx/tools-java again, against what is registered
validate:
  AAA_SPDX_TOOLS_JAR={{SPDX_TOOLS_JAR}} ./scripts/validate-registered.sh

# What is registered, and what carrying it costs
registry:
  ./scripts/show-registry.py

# Remove what a run leaves behind; keeps registry/ unless passed --registry
clean *args:
  ./scripts/clean.sh {{args}}

# Before pushing: tests, clean tree, no personal data, no oversized blob
preflight:
  ./scripts/preflight.sh
