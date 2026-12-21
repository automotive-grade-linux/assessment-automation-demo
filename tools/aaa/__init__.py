# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""This proof of concept.

What belongs here: the evidence gate, the overlay, the registry and its digests,
routing, the Skill boundary the broker draws, and the reports a reviewer reads.
Everything whose shape is a decision this project made rather than something a
standard or a build system dictated.

What it may import: ``tools.sbom``, ``tools.yocto`` and the standard library.
It is the top of the stack, so nothing imports it back.
``tests/test_invariants.py`` enforces the direction.
"""
