# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Record what an advisory snapshot is, with a digest per file and a guarantee per source.

A snapshot is the second clock: a build is registered once and assessed many times, and
each (build, advisory snapshot) pairing is one generation. Advisory data moves on its own
clock, so re-fetching it later gives different numbers - which is the reason the snapshot
exists, and the reason every file in it is digested here.

The guarantee differs by source and is stated per source rather than assumed. CVSS comes
free with the advisory pin, EPSS has dated files that can be re-fetched, and KEV exists
only as our copy.

The counts and URLs come from the `KEY=VALUE` output the fetch and derive steps left in
the snapshot as `.fetched` and `.derived`; this reads them and removes them.

Usage:
    python -m tools.aaa.snapshot_record --snapshot registry/advisory/2026-05-03/<build> \
        --build-id <build> --snapshot-date 2026-05-03
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while block := handle.read(1 << 20):
            h.update(block)
    return f"sha256:{h.hexdigest()}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--build-id", required=True)
    parser.add_argument("--snapshot-date", required=True)
    args = parser.parse_args(argv)

    snapshot = pathlib.Path(args.snapshot)
    build_id, epss_date = args.build_id, args.snapshot_date
    fetched = dict(
        line.split("=", 1)
        for line in (snapshot / ".fetched").read_text().splitlines()
        if "=" in line
    )
    derived = dict(
        line.split("=", 1)
        for line in (snapshot / ".derived").read_text().splitlines()
        if "=" in line
    )

    files = sorted(
        p.name for p in snapshot.iterdir() if p.is_file() and not p.name.startswith(".")
    )
    dirs = sorted(p.name for p in snapshot.iterdir() if p.is_dir())

    record = {
        "schema": "aaa.advisory-snapshot/1",
        # The date, not the directory name: the directory is <date>/<build id> now, and
        # the build half is derived_for_build below.
        "snapshot": epss_date,
        "synthetic": False,
        "derived_for_build": build_id,
        "note": "Advisory data moves on its own clock. This snapshot is what one "
                "generation cited; re-fetching it later gives different numbers, "
                "which is the reason it exists.",
        "contents": files + dirs,
        "digests": {name: digest(snapshot / name) for name in files},
        "sources": {
            "epss": {
                "url": fetched.get("EPSS_URL"),
                "date": epss_date,
                "header": fetched.get("EPSS_HEADER"),
                "rows": int(fetched.get("EPSS_ROWS", 0)),
                "guarantee": "dated_publication",
            },
            "kev": {
                "url": fetched.get("KEV_URL"),
                "date_released": fetched.get("KEV_RELEASED"),
                "count": int(fetched.get("KEV_COUNT", 0)),
                "guarantee": "mirrored_copy",
            },
            "cvss": {
                "from": "nvd-fkie at the revision the build resolved",
                "covered": derived.get("cvss"),
                "guarantee": "covered_by_advisory_pin",
            },
        },
        "queue": {"cves": derived.get("cves"), "residual": derived.get("residual")},
    }
    (snapshot / "snapshot.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    for scratch in (".fetched", ".derived"):
        (snapshot / scratch).unlink()
    print(f"snapshot {snapshot} written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
