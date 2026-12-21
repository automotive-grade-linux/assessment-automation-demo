# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Yocto and OpenEmbedded specifics.

What belongs here: anything that knows about bitbake, recipes, ``DL_DIR``,
``SRC_URI``, ``PACKAGECONFIG``, layer revisions, or the particular shape of what
``sbom-cve-check`` and ``create-spdx-3.0`` emit. If a fact can only be learned
from a build tree, learning it is this layer's job.

What it may import: ``tools.sbom`` and the standard library. Nothing from
``tools.aaa`` - this layer knows Yocto, not our pipeline, our registry or our
evidence gate. ``tests/test_invariants.py`` enforces the direction.
"""
