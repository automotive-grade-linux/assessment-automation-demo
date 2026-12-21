# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Which identifiers on a component can actually reach an advisory database.

The question sounds like string handling and is not. A component can carry several
identifiers and still be unfindable: a purl whose type has no advisory feed behind it
names the component without letting anyone look it up, and a CPE with a wildcard
vendor matches whatever happens to share the product name. Counting either as an
identifier reports coverage the pipeline does not have.

One function, and two callers: `sbom/normalize.py` computes it while streaming and
`aaa/registry.py` recomputes it after applying approved identifiers. Two copies of a
rule drift, and the caller reading the stale one passes for the wrong reason.

Which purl types are feedless is the caller's fact, not this module's. Yocto is the
default because it is what this repository was built against: `pkg:yocto` is a
registered purl type with no database keyed on it. A project reusing this layer passes
its own set - `pkg:openwrt`, a vendor's internal type - and gets the same reasoning.
"""

from __future__ import annotations

# Registered purl types that name a component without making it findable. A component
# carrying only one of these has an identifier and no way to use it.
FEEDLESS_PURL_TYPES = frozenset({"yocto"})

# A CPE vendor field holding one of these is not a vendor. `*` matches every vendor,
# and the other two are what a generator writes when it had nothing to write.
UNSET_CPE_VENDORS = frozenset({"*", "", "-"})


def purl_type(purl: str) -> str | None:
    """The type segment of a purl: ``pkg:yocto/core/libpam@1.7.2`` -> ``yocto``."""
    if not purl.startswith("pkg:"):
        return None
    rest = purl[len("pkg:"):]
    return rest.split("/", 1)[0].split("@", 1)[0] or None


def cpe_has_real_vendor(cpe: str) -> bool:
    """Whether a CPE 2.3 string names a vendor rather than leaving the field unset."""
    parts = cpe.split(":")
    return len(parts) > 3 and parts[3] not in UNSET_CPE_VENDORS


def has_usable_identifier(
    purls: list[str],
    cpes: list[str],
    feedless_purl_types: frozenset[str] = FEEDLESS_PURL_TYPES,
) -> bool:
    """Can anything here be looked up in an advisory database?

    True if a purl of a type with a feed behind it is present, or a CPE names a real
    vendor. A component with nothing but a feedless purl and wildcard CPEs is
    identified in name only, and the loop needs that recorded rather than re-derived.
    """
    if any(purl_type(purl) not in feedless_purl_types for purl in purls):
        return True
    return any(cpe_has_real_vendor(cpe) for cpe in cpes)
