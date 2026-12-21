#!/usr/bin/env python3
# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Build the SYNTHETIC scenario fixture.

Everything under scenarios/build is fabricated. Every artefact is small, marked
synthetic where a field allows it, and shaped exactly like the real thing so the
deterministic pipeline exercises the same code paths it would on a registered
build. Nothing here is a measurement; docs/content/en/findings/index.md holds the real numbers.

The fixture is deterministic: running it twice produces byte-identical output
(archives are written with fixed mtimes), so a scenario run can be frozen and
replayed.

Components chosen so each case has a concrete record:

  openssl      CVE-2026-11001  residual; fix-commit route; not compiled
               -> the gate proposes not_affected     (case 1: approve)
  openssl      CVE-2026-11002  residual; programFiles route; IS compiled
               -> proposal affected, automatic       (risk-raising needs nobody)
  libpam       CVE-2026-11007  upstream tool-derived not_affected on a flat
               9-artefact "source list" -> gate verify FAILS
               -> under_investigation                (case 3: never proposed)
  busybox      CVE-2026-11003  recipe-declared Ignored -> gate not_applicable
  zlib         CVE-2026-11004  Patched; the scanner reports it anyway
               -> suppressed_by_primary_vex          (the cheap win)
  expat        CVE-2026-11005  residual; no structured route; prose residue
               -> L2 Skill extracts a path, L1 finds it compiled -> affected
  linux-yocto  CVE-2026-11006  residual kernel CVE; programFiles; not compiled
               -> not_affected proposal              (case 1, kernel flavour)
  libxcrypt    pkg:yocto only; the identifier registry already carries an
               accepted purl -> usable from generation 1
  libyaml      pkg:yocto only; nothing in the registry
               -> unassessed in gen 1; the reviewer's `improve:` comment adds a
               registry entry; gen 2 the scanner reaches it and finds
               CVE-2026-11008                        (case 2: correction as input)

Usage:
    python3 scenarios/make_fixture.py [--out scenarios/build]
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import pathlib
import sys
import tarfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from tools.sbom import spdxio  # noqa: E402
from tools.yocto.sbom_index import _features  # noqa: E402

EPOCH = 1755648000  # 2026-08-20T00:00:00Z, fixed so archives are reproducible

SYNTH = "SYNTHETIC scenario fixture - not a measurement"


# ---------------------------------------------------------------- helpers

def write_json(path: pathlib.Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


def make_targz(path: pathlib.Path, files: dict[str, str]) -> None:
    """A reproducible .tar.gz: fixed mtime, fixed owner, sorted members."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name in sorted(files):
            data = files[name].encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = EPOCH
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as handle:
        with gzip.GzipFile(fileobj=handle, mode="wb", mtime=EPOCH) as gz:
            gz.write(raw.getvalue())


# ---------------------------------------------------------------- components

COMPONENTS = {
    "openssl": {"version": "3.0.13", "purls": ["pkg:generic/openssl@3.0.13"],
                "cpes": ["cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*"]},
    "libpam": {"version": "1.5.3", "purls": [],
               "cpes": ["cpe:2.3:a:linux-pam:linux-pam:1.5.3:*:*:*:*:*:*:*"]},
    "busybox": {"version": "1.36.1", "purls": [],
                "cpes": ["cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"]},
    "zlib": {"version": "1.3.1", "purls": ["pkg:generic/zlib@1.3.1"],
             "cpes": ["cpe:2.3:a:zlib:zlib:1.3.1:*:*:*:*:*:*:*"]},
    "expat": {"version": "2.6.2", "purls": ["pkg:generic/expat@2.6.2"],
              "cpes": ["cpe:2.3:a:libexpat_project:libexpat:2.6.2:*:*:*:*:*:*:*"]},
    "linux-yocto": {"version": "6.6.32", "purls": [],
                    "cpes": ["cpe:2.3:o:linux:linux_kernel:6.6.32:*:*:*:*:*:*:*"]},
    # Only a pkg:yocto purl: no advisory feed can be reached with it. The
    # identifier registry is where usable identifiers for these come from.
    "libxcrypt": {"version": "4.4.36", "purls": ["pkg:yocto/libxcrypt@4.4.36"], "cpes": []},
    "libyaml": {"version": "0.2.5", "purls": ["pkg:yocto/libyaml@0.2.5"], "cpes": []},
}

BUILD_ONLY = {"gcc-cross-x86_64": {"version": "13.2.0"}}


def image_sbom() -> dict:
    # The agent and the tool are elements, not strings. Yocto emits them as
    # Organization and Tool elements that every CreationInfo points at, and a
    # fixture that only carries the references models an SPDX document that no
    # validator accepts, which made the fixture useless for checking the
    # reduced document is valid.
    graph: list[dict] = [
        {
            "type": "CreationInfo",
            "@id": "_:creation",
            "created": "2026-08-20T00:00:00Z",
            "createdBy": ["urn:aaa:scenario:synthetic-build-agent"],
            "createdUsing": ["urn:aaa:scenario:make-fixture"],
            "specVersion": "3.0.1",
        },
        {
            "type": "Organization",
            "spdxId": "urn:aaa:scenario:synthetic-build-agent",
            "creationInfo": "_:creation",
            "name": "synthetic build agent",
        },
        {
            "type": "Tool",
            "spdxId": "urn:aaa:scenario:make-fixture",
            "creationInfo": "_:creation",
            "name": "scenarios/make_fixture.py",
        },
    ]
    for name, meta in COMPONENTS.items():
        element = {
            "type": "software_Package",
            "spdxId": f"http://spdx.org/spdxdocs/scenarios/{name}/package/{name}",
            "name": name,
            "creationInfo": "_:creation",
            "software_packageVersion": meta["version"],
            "software_primaryPurpose": "install",
            "software_sourceInfo": f"{SYNTH}; recipe {name}.bb in meta-scenario",
            "externalIdentifier": (
                [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl",
                  "identifier": purl} for purl in meta["purls"]]
                + [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23",
                    "identifier": cpe} for cpe in meta["cpes"]]
            ),
        }
        if name in ("openssl", "zlib"):
            element["verifiedUsing"] = [
                {"type": "Hash", "algorithm": "sha256", "hashValue": "0" * 64}
            ]
        graph.append(element)
    for name, meta in BUILD_ONLY.items():
        graph.append(
            {
                "type": "software_Package",
                "spdxId": f"http://spdx.org/spdxdocs/scenarios/{name}/package/{name}",
                "name": name,
                "creationInfo": "_:creation",
                "software_packageVersion": meta["version"],
                "software_primaryPurpose": "other",
            }
        )
    graph.append(
        {
            "type": "Relationship",
            "spdxId": "http://spdx.org/spdxdocs/scenarios/openssl/relationship/dependsOn-zlib",
            "relationshipType": "dependsOn",
            "creationInfo": "_:creation",
            "from": "http://spdx.org/spdxdocs/scenarios/openssl/package/openssl",
            "to": ["http://spdx.org/spdxdocs/scenarios/zlib/package/zlib"],
        }
    )
    return {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": graph}


# ------------------------------------------------------- primary assessment

def cve_yocto() -> dict:
    return {
        "version": "1",
        "comment": SYNTH,
        "package": [
            {
                "name": "openssl",
                "version": "3.0.13",
                "issue": [
                    {"id": "CVE-2026-11001", "status": "Unpatched",
                     "summary": "PEM decoder over-read (synthetic)"},
                    {"id": "CVE-2026-11002", "status": "Unpatched",
                     "summary": "X.509 verification flaw (synthetic)"},
                ],
            },
            {
                "name": "libpam",
                "version": "1.5.3",
                "issue": [
                    {
                        "id": "CVE-2026-11007",
                        "status": "Ignored",
                        # The load-bearing record: the analysis tool computed
                        # vulnerableCodeNotPresent from a source list that is a
                        # flat list of fetched artefacts. Absent from the recipe
                        # VEX, so partition marks it derived_by=tool.
                        "detail": "not-applicable-config",
                        "description": "affected module not present in compiled "
                        "source list (computed by the analysis tool)",
                    }
                ],
            },
            {
                "name": "busybox",
                "version": "1.36.1",
                "issue": [
                    {
                        "id": "CVE-2026-11003",
                        "status": "Ignored",
                        "detail": "not-applicable-platform",
                        "description": "affected applet is not enabled in this "
                        "defconfig (declared in the recipe by the maintainer)",
                    }
                ],
            },
            {
                "name": "zlib",
                "version": "1.3.1",
                "issue": [
                    {"id": "CVE-2026-11004", "status": "Patched",
                     "detail": "fixed-version",
                     "description": "fixed in 1.3.1 (synthetic)"}
                ],
            },
            {
                "name": "expat",
                "version": "2.6.2",
                "issue": [
                    {"id": "CVE-2026-11005", "status": "Unpatched",
                     "summary": "XML parser state confusion (synthetic)"}
                ],
            },
            {
                "name": "linux-yocto",
                "version": "6.6.32",
                "issue": [
                    {"id": "CVE-2026-11006", "status": "Unpatched",
                     "summary": "veth driver use-after-free (synthetic)"}
                ],
            },
        ],
    }


def recipe_vex() -> dict:
    # Only what a maintainer wrote into a recipe (CVE_STATUS). libpam is
    # deliberately absent: its Ignored was computed, and that difference is what
    # the gate acts on.
    return {
        "version": "1",
        "comment": SYNTH,
        "package": [
            {"name": "busybox", "version": "1.36.1",
             "issue": [{"id": "CVE-2026-11003"}]}
        ],
    }


# ------------------------------------------------------- compiled index

def _tree(prefix: str, stems: list[str]) -> list[str]:
    return [f"{prefix}/{stem}" for stem in stems]


def compiled_index() -> dict:
    openssl_paths = sorted(
        _tree("crypto/x509", [f"x509_{n}.c" for n in
              ["vfy", "cmp", "obj", "req", "att", "v3", "lu", "d2", "ext", "txt"]])
        + _tree("crypto/asn1", [f"a_{n}.c" for n in
                ["verify", "sign", "digest", "int", "bitstr", "octet", "print", "time"]])
        + _tree("crypto/evp", [f"evp_{n}.c" for n in
                ["enc", "key", "pbe", "lib", "fetch", "cipher", "md", "mac"]])
        + _tree("ssl", [f"ssl_{n}.c" for n in
                ["lib", "cert", "ciph", "sess", "rsa", "txt", "asn1", "conf"]])
        + _tree("ssl/statem", [f"statem_{n}.c" for n in ["lib", "clnt", "srvr", "dtls"]])
        + _tree("crypto/bn", [f"bn_{n}.c" for n in ["add", "div", "exp", "gcd", "lib", "mod"]])
        + _tree("include/openssl", ["ssl.h", "evp.h", "x509.h", "bn.h", "asn1.h"])
        + _tree("crypto", ["cryptlib.c", "mem.c", "ex_data.c", "init.c"])
        # crypto/pem/pem_lib.c is deliberately NOT here: CVE-2026-11001's fix
        # touches it and it was not compiled, which is what the gate confirms.
    )
    kernel_paths = sorted(
        ["init/main.c", "kernel/fork.c", "kernel/exit.c", "mm/memory.c",
         "fs/namei.c", "include/linux/module.h", "include/linux/sched.h",
         "drivers/net/loopback.c", "drivers/char/mem.c", "net/core/dev.c",
         "net/core/sock.c", "lib/string.c", "arch/x86/kernel/setup.c"]
        + _tree("kernel/sched", ["core.c", "fair.c", "rt.c"])
        + _tree("drivers/base", ["core.c", "bus.c", "dd.c"])
        # drivers/net/veth.c is NOT compiled into this image.
    )
    expat_paths = sorted(
        _tree("lib", ["xmlparse.c", "xmltok.c", "xmlrole.c", "xmltok_impl.c",
                      "expat.h", "xmlrole.h", "xmltok.h", "internal.h",
                      "siphash.h", "winconfig.h"])
        + _tree("lib/inner", [f"chunk_{i:02d}.c" for i in range(40)])
        + ["Makefile", "configure.ac", "expat_config.h"]
    )
    # The libpam entry reproduces the real failure shape: a flat list of nine
    # fetched artefacts that upstream accepted as a compiled-sources list.
    libpam_paths = [
        "Linux-PAM-1.5.3.tar.xz", "Linux-PAM-1.5.3.tar.xz.asc",
        "0001-fix-build.patch", "0002-configure.patch", "pam.conf",
        "99_pam", "libpam.checksum", "run-ptest", "site.conf",
    ]
    components = {
        "openssl": {"compiled_sources_enabled": True, "paths": openssl_paths},
        "linux-yocto": {"compiled_sources_enabled": True, "paths": kernel_paths},
        "expat": {"compiled_sources_enabled": True, "paths": expat_paths},
        "libpam": {"compiled_sources_enabled": False, "paths": libpam_paths},
        "zlib": {"compiled_sources_enabled": False,
                 "paths": ["zlib-1.3.1.tar.gz", "zlib.conf"]},
    }
    for entry in components.values():
        entry["features"] = _features(entry["paths"])
    body = {
        "schema": "aaa.compiled-index/1",
        "note": SYNTH,
        "components": components,
    }
    return {**body, "content_digest": spdxio.sha256_canonical(body)}


# ------------------------------------------------------- advisory records

def cve_records() -> dict[str, dict]:
    def record(cve: str, cna: dict) -> dict:
        return {
            "dataType": "CVE_RECORD",
            "dataVersion": "5.1",
            "cveMetadata": {"cveId": cve, "state": "PUBLISHED"},
            "containers": {"cna": cna},
        }

    return {
        "CVE-2026-11001": record("CVE-2026-11001", {
            "descriptions": [{"lang": "en", "value": f"{SYNTH}: PEM decoder "
                              "over-read in OpenSSL before 3.0.14."}],
            "references": [
                {"url": "https://github.com/openssl/openssl/commit/"
                        "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
                 "tags": ["patch"]},
                {"url": "https://www.openssl.org/news/secadv/20260501.txt",
                 "tags": ["vendor-advisory"]},
            ],
        }),
        "CVE-2026-11002": record("CVE-2026-11002", {
            "descriptions": [{"lang": "en", "value": f"{SYNTH}: certificate "
                              "verification flaw."}],
            "affected": [{"vendor": "openssl", "product": "openssl",
                          "programFiles": ["crypto/x509/x509_vfy.c"]}],
        }),
        "CVE-2026-11005": record("CVE-2026-11005", {
            # No programFiles, no patch-tagged reference: the prose residue.
            "descriptions": [{"lang": "en", "value": f"{SYNTH}: state confusion "
                              "in the XML parser implemented in lib/xmlparse.c "
                              "allows crafted input to corrupt parser state."}],
            "references": [{"url": "https://libexpat.example/advisory",
                            "tags": ["vendor-advisory"]}],
        }),
        "CVE-2026-11006": record("CVE-2026-11006", {
            "descriptions": [{"lang": "en", "value": f"{SYNTH}: use-after-free "
                              "in the veth driver."}],
            "affected": [{"vendor": "linux", "product": "linux_kernel",
                          "programFiles": ["drivers/net/veth.c"]}],
        }),
        "CVE-2026-11008": record("CVE-2026-11008", {
            "descriptions": [{"lang": "en", "value": f"{SYNTH}: heap overflow "
                              "in libyaml scanner."}],
            "affected": [{"vendor": "yaml", "product": "libyaml",
                          "programFiles": ["src/scanner.c"]}],
        }),
    }


PATCH_11001 = """From 1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b Mon Sep 17 00:00:00 2001
From: Scenario Fixture <fixture@example.invalid>
Date: Thu, 20 Aug 2026 00:00:00 +0000
Subject: [PATCH] Fix PEM decoder over-read (SYNTHETIC)

diff --git a/crypto/pem/pem_lib.c b/crypto/pem/pem_lib.c
index 0000001..0000002 100644
--- a/crypto/pem/pem_lib.c
+++ b/crypto/pem/pem_lib.c
@@ -1,3 +1,4 @@
+/* bounds check added */
diff --git a/test/pem_test.c b/test/pem_test.c
index 0000003..0000004 100644
--- a/test/pem_test.c
+++ b/test/pem_test.c
@@ -1,2 +1,3 @@
+/* regression test */
"""


# ------------------------------------------------------- scanner output

def scan(generation: int) -> dict:
    matches = [
        {   # already answered by the primary VEX -> suppressed
            "vulnerability": {"id": "CVE-2026-11004", "severity": "Medium"},
            "artifact": {"name": "zlib", "version": "1.3.1"},
            "matchDetails": [{"matcher": "stock-matcher",
                              "searchedBy": {"package": {"name": "zlib"}}}],
        },
        {   # corroborates a residual the primary already has -> both
            "vulnerability": {"id": "CVE-2026-11001", "severity": "High"},
            "artifact": {"name": "openssl", "version": "3.0.13"},
            "matchDetails": [{"matcher": "stock-matcher",
                              "searchedBy": {"purl": "pkg:generic/openssl@3.0.13"}}],
        },
        {   # wildcard-vendor CPE collision: mechanically settled, never
            # reaches a model. The component is not in the SBOM at all.
            "vulnerability": {"id": "CVE-2026-11011", "severity": "Low"},
            "artifact": {"name": "bash", "version": "5.2"},
            "matchDetails": [{"matcher": "stock-matcher",
                              "searchedBy": {"cpes": [
                                  "cpe:2.3:a:*:bash:5.2:*:*:*:*:*:*:*"]}}],
        },
        {   # +git version string defeats the range parser: also mechanical
            "vulnerability": {"id": "CVE-2026-11012", "severity": "Medium"},
            "artifact": {"name": "openssl", "version": "3.0.13+gitAUTOINC"},
            "matchDetails": [{"matcher": "stock-matcher",
                              "searchedBy": {"cpes": [
                                  "cpe:2.3:a:openssl:openssl:3.0.13\\+git:*:*:*:*:*:*:*"]}}],
        },
    ]
    if generation >= 2:
        matches.append(
            {   # Reachable only after the reviewer's registry correction gave
                # libyaml a usable identifier. The correction became an input.
                "vulnerability": {"id": "CVE-2026-11008", "severity": "High"},
                "artifact": {
                    "name": "libyaml",
                    "version": "0.2.5",
                    "properties": [{"name": "aaa:component", "value": "libyaml"}],
                },
                "matchDetails": [{"matcher": "stock-matcher",
                                  "searchedBy": {"purl": "pkg:github/yaml/libyaml@0.2.5"}}],
            }
        )
    return {"comment": SYNTH, "descriptor": {"name": "grype", "version": "0.0-scenario"},
            "matches": matches}


# ------------------------------------------------------- severity inputs

def severity_inputs(out: pathlib.Path) -> None:
    rows = [
        ("CVE-2026-11001", "0.62131", "0.97"),
        ("CVE-2026-11002", "0.01412", "0.61"),
        ("CVE-2026-11005", "0.00233", "0.32"),
        ("CVE-2026-11006", "0.88410", "0.99"),
    ]
    lines = ["#model_version:v2025.03.14,score_date:2026-08-20T00:00:00+0000",
             "cve,epss,percentile"] + [",".join(row) for row in rows]
    (out / "epss.csv").write_text("\n".join(lines) + "\n")
    write_json(out / "kev.json", {
        "title": f"KEV catalogue ({SYNTH})",
        "catalogVersion": "2026.08.20",
        "dateReleased": "2026-08-20T00:00:00Z",
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-11006",
                             "shortDescription": SYNTH}],
    })
    write_json(out / "advisories.json", {
        "CVE-2026-11001": {"base": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
        "CVE-2026-11002": {"base": 5.3, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
        "CVE-2026-11005": {"base": 6.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"},
        "CVE-2026-11006": {"base": 7.8, "vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
    })
    (out / "cves.txt").write_text(
        "\n".join(["CVE-2026-11001", "CVE-2026-11002", "CVE-2026-11005",
                   "CVE-2026-11006"]) + "\n")


# ------------------------------------------------------- upstream archives

def dl_dir(out: pathlib.Path) -> None:
    make_targz(out / "openssl-3.0.13.tar.gz", {
        "openssl-3.0.13/crypto/pem/pem_lib.c": "/* synthetic upstream source */\n",
        "openssl-3.0.13/crypto/x509/x509_vfy.c": "/* synthetic */\n",
        "openssl-3.0.13/ssl/ssl_lib.c": "/* synthetic */\n",
        "openssl-3.0.13/LICENSE": "Apache-2.0 (synthetic fixture)\n",
        "openssl-3.0.13/README": SYNTH + "\n",
    })
    make_targz(out / "linux-yocto-6.6.32.tar.gz", {
        "linux-6.6.32/init/main.c": "/* synthetic */\n",
        "linux-6.6.32/drivers/net/veth.c": "/* synthetic */\n",
        "linux-6.6.32/kernel/fork.c": "/* synthetic */\n",
        "linux-6.6.32/COPYING": "GPL-2.0-only (synthetic fixture)\n",
    })
    make_targz(out / "expat-2.6.2.tar.gz", {
        "expat-2.6.2/lib/xmlparse.c": "/* synthetic */\n",
        "expat-2.6.2/lib/xmltok.c": "/* synthetic */\n",
        "expat-2.6.2/COPYING": "MIT (synthetic fixture)\n",
    })


# ------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="scenarios/build")
    args = parser.parse_args(argv)
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    write_json(out / "image.spdx.json", image_sbom())
    write_json(out / "cve-yocto.json", cve_yocto())
    write_json(out / "recipe.vex.json", recipe_vex())
    write_json(out / "compiled-index.json", compiled_index())

    records = out / "cve-records"
    for cve, record in cve_records().items():
        write_json(records / f"{cve}.json", record)

    corpus = out / "patch-corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    (corpus / "0001-pem-fix.patch").write_text(PATCH_11001)
    write_json(corpus / "index.json", {
        "comment": SYNTH,
        "stored": {
            "https://github.com/openssl/openssl/commit/"
            "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b": "0001-pem-fix.patch"
        },
    })

    write_json(out / "unpatched.json", [
        ["openssl", "CVE-2026-11001"],
        ["openssl", "CVE-2026-11002"],
        ["expat", "CVE-2026-11005"],
        ["linux-yocto", "CVE-2026-11006"],
    ])

    write_json(out / "scan.gen1.json", scan(1))
    write_json(out / "scan.gen2.json", scan(2))
    severity_inputs(out)
    dl_dir(out / "dl-dir")

    write_json(out / "evidence-components.json", [
        {"name": "openssl", "version": "3.0.13"},
        {"name": "linux-yocto", "version": "6.6.32"},
        {"name": "expat", "version": "2.6.2"},
    ])
    write_json(out / "recipe-vars.json", {
        "openssl": {"PACKAGECONFIG": "no-idea no-mdc2", "PV": "3.0.13"},
        "linux-yocto": {"PV": "6.6.32"},
        "expat": {"PV": "2.6.2"},
    })

    print(f"fixture written to {out} ({SYNTH})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
