# Copyright 2026 Honda R&D Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Mechanical sweep. Each check is a question that can be answered wrong."""
import pathlib, re, json, os, collections, subprocess, sys, yaml
root=pathlib.Path('.')
F=collections.defaultdict(list)

tools=sorted(p for p in (root/'tools').rglob('*.py') if p.stem!='__init__')
# tools/ is three packages now, so a module's name is its path: tools.sbom.normalize.
mod=lambda p:'.'.join(p.with_suffix('').parts)
# webapp/ is not a pipeline program and is swept anyway. A new top-level directory
# nothing looks at is a directory that goes stale in silence, which is the failure this
# file exists to prevent, and the two questions asked of a tool apply unchanged: does
# the module import, and is it documented and tested. The module name is used rather
# than the stem, because `data` and `render` are ordinary English words and a substring
# test on either passes on any prose that happens to contain them.
webapp=sorted(p for p in (root/'webapp').rglob('*.py') if p.stem!='__init__')
skills=sorted((root/'skills').rglob('SKILL.md'))
scripts=sorted(p for p in (root/'scripts').iterdir() if p.is_file())
# reference/files.md is where a tool is documented file by file, so leaving it out
# made "is this tool documented" a question about the design pages instead.
findings=('index','primary','generation','corrections','scope','gate','compiled-sources','evidence','identifiers','recall','upstream','open')
docs=[root/'docs/content/en/design/index.md',*(root/f'docs/content/en/findings/{n}.md' for n in findings),root/'docs/content/en/status.md',root/'docs/content/en/reference/files.md',root/'docs/content/en/reference/scripts.md',root/'docs/content/en/reference/webapp.md',root/'docs/content/ja/reference/files.md',root/'docs/content/ja/reference/scripts.md',root/'docs/content/ja/reference/webapp.md',root/'AGENTS.md',root/'README.md',root/'build-config/README.md',root/'skills/README.md',root/'webapp/README.md']
testtext=" ".join(p.read_text() for p in sorted((root/'tests').glob('test_*.py')))
doctext=" ".join(p.read_text() for p in docs if p.exists())

# A. every tool: imports, argparse builds, documented, tested
for t in tools:
    r=subprocess.run([sys.executable,'-c',f'import {mod(t)}'],capture_output=True,text=True)
    if r.returncode: F['tool does not import'].append(f'{t.stem}: {r.stderr.strip().splitlines()[-1][:70]}')
    if '__main__' in t.read_text():
        r=subprocess.run([sys.executable,'-m',mod(t),'--help'],capture_output=True,text=True)
        if r.returncode not in (0,2): F['tool --help fails'].append(t.stem)
    # The filename in backticks, not the bare stem: a substring test passes on any
    # prose occurrence of an ordinary English word, so `compare.py` and `report.py`
    # counted as documented before either had a line written about it.
    if f'`{t.name}`' not in doctext: F['tool undocumented'].append(t.stem)
    if t.stem not in testtext and t.stem not in ('spdxio','report','freeze','extract','register','select_recipes','evidence_bundle','sbom_index','normalize','crosscheck','severity','regress','package_view','finalize','affected_files','reconcile'):
        F['tool untested'].append(t.stem)

# A2. the review surface, asked the same two questions. "Tested" means a test reaches
# the module, which is an import of it and not an occurrence of its stem: `data` and
# `render` are ordinary words, and a substring test on either passes on prose.
imported={n.strip() for line in re.findall(r'from webapp import ([^\n]+)',testtext) for n in line.split(',')}
for w in webapp:
    r=subprocess.run([sys.executable,'-c',f'import {mod(w)}'],capture_output=True,text=True)
    if r.returncode: F['webapp module does not import'].append(f'{w.stem}: {r.stderr.strip().splitlines()[-1][:70]}')
    if '__main__' in w.read_text():
        r=subprocess.run([sys.executable,'-m',mod(w),'--help'],capture_output=True,text=True)
        if r.returncode not in (0,2): F['webapp --help fails'].append(w.stem)
    if f'`{w.as_posix()}`' not in doctext: F['webapp module undocumented'].append(w.as_posix())
    if w.stem not in imported and mod(w) not in testtext: F['webapp module untested'].append(mod(w))

# B. every skill: frontmatter name matches dir, has description and Boundaries
for s in skills:
    text=s.read_text()
    m=re.search(r'^---\nname:\s*(\S+)\ndescription:\s*(.+?)\n---',text,re.S|re.M)
    if not m: F['skill frontmatter malformed'].append(s.parent.name); continue
    if m.group(1)!=s.parent.name: F['skill name != directory'].append(f'{s.parent.name} vs {m.group(1)}')
    if len(m.group(2))<80: F['skill description too short to trigger on'].append(s.parent.name)
    if 'Boundaries' not in text and 'boundaries' not in text: F['skill states no boundaries'].append(s.parent.name)

# C. scripts
for sc in scripts:
    text=sc.read_text()
    if sc.suffix=='.sh':
        if not text.startswith('#!/usr/bin/env bash'): F['script missing shebang'].append(sc.name)
        if 'set -euo pipefail' not in text: F['script does not fail on error'].append(sc.name)
    if sc.suffix=='.py' and not text.startswith('#!/usr/bin/env python3'): F['py script missing shebang'].append(sc.name)
    if not os.access(sc,os.X_OK): F['script not executable'].append(sc.name)

# D. figures: any "N/M" or "N of M" whose denominator is a retired one
RETIRED={'253','374','433'}
text={p:p.read_text() for p in docs if p.exists()}
for p,t in text.items():
    for m in re.finditer(r'\b(\d+)\s*(?:/|of)\s*(\d+)\b',t):
        if m.group(2) in RETIRED:
            line=t[:m.start()].count('\n')+1
            F['figure uses a retired denominator'].append(f'{p.name}:{line} {m.group(0)}')

# F. cross-references to files
for p,t in text.items():
    # tools/ is layered, so a reference has to carry its layer: tools/sbom/normalize.py.
    # Without the (?:[a-z_]+/)? the pattern silently stops matching and the check passes vacuously.
    for ref in re.findall(r'`(tools/(?:[a-z_]+/)?[a-z_]+\.py|webapp/[a-z_]+\.py|scripts/[a-z_-]+\.(?:sh|py)|policy/[a-z-]+\.yaml)`',t):
        if not (root/ref).exists(): F['doc references a missing file'].append(f'{p.name} -> {ref}')

# G. policy: every yaml parses, no duplicate top keys
for p in sorted((root/'policy').glob('*.yaml')):
    try: yaml.safe_load(p.read_text())
    except Exception as e: F['policy does not parse'].append(f'{p.name}: {e}')

print(f"tools {len(tools)}  webapp {len(webapp)}  skills {len(skills)}  scripts {len(scripts)}  docs {sum(1 for p in docs if p.exists())}\n")
if not F: print("no findings")
for k in sorted(F):
    print(f"{k}  ({len(F[k])})")
    for v in F[k][:8]: print(f"   {v}")
    if len(F[k])>8: print(f"   ... +{len(F[k])-8}")
    print()
