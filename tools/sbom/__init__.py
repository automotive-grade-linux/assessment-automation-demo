# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""SBOM and vulnerability work that is not specific to any build system.

What belongs here: SPDX, purl and CPE handling, CVE List V5, CVSS, EPSS, KEV,
and reading a scanner's output. Anything a project other than this one could
pick up unchanged.

What it may import: the standard library and third-party packages. Nothing from
``tools.yocto``, nothing from ``tools.aaa``. This layer is the bottom of the
stack, so an import in either of those directions welds it to a caller and it
stops being extractable. ``tests/test_invariants.py`` enforces the direction.
"""
