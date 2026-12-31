#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
python3 - <<'PY'
from collections import Counter
from pathlib import Path
import re
import sys

notices = Path('THIRD_PARTY_NOTICES.md').read_text(encoding='utf-8')
match = re.search(r'^### Adapted files\s*\n(.*?)(?=^### |^## |\Z)', notices, re.M | re.S)
if not match:
    sys.exit('missing adapted-files table')
rows = re.findall(r'^\|\s*`(src/[^`]+)`\s*\|\s*rust-anything\s+`([^`]+)`\s*\|', match.group(1), re.M)
if not rows:
    sys.exit('empty adapted-files table')
listed = Counter(rows)
headers = Counter()
errors = []
markers = re.compile(r'Apache|SPDX|Anthropic|Copyright', re.I)
licence_key = re.compile(r'^\s*license\s*:', re.I)
adapted = re.compile(r'// Adapted from rust-anything\s+(src/\S+)\s+\(MIT, Copyright \(c\) 2026 Erkam Yaman\)\. See THIRD_PARTY_NOTICES\.md\.')
junk = {'.DS_Store'}
allowed = {
    ('src/scaffold.rs', '            for marker in ["Anthropic", "SPDX", "Copyright", "Apache"] {'),
    ('skills/rattle-anything/SKILL.md', 'Unofficial; not affiliated with or endorsed by Anthropic. This skill drives the `rattle-anything` CLI. For writing Rattle itself, use Rattle\'s own skills: https://github.com/anthropics/rattle/tree/main/skills. Nothing is copied from them here.'),
    ('scripts/worker/bootstrap-rattle.sh', 'RATTLE_REPO=${RATTLE_REPO:-https://github.com/anthropics/rattle.git}'),
    ('scripts/worker/hetzner-cloud-init.yaml', '      RATTLE_REPO=https://github.com/anthropics/rattle.git'),
    ('scripts/worker/hetzner-cloud-init.yaml', '      RATTLE_REPO=${RATTLE_REPO:-https://github.com/anthropics/rattle.git}'),
}
for folder in ('src', 'templates', 'examples', 'skills', 'scripts/worker'):
    for path in Path(folder).rglob('*'):
        if not path.is_file() or path.name in junk or '__pycache__' in path.parts:
            continue
        name = path.as_posix()
        text = path.read_bytes().decode('utf-8', errors='replace')
        for number, line in enumerate(text.splitlines(), 1):
            if folder == 'skills' and licence_key.match(line):
                errors.append(f'{name}:{number}: licence frontmatter in skills')
            if (name, line) in allowed:
                continue
            header = adapted.fullmatch(line) if folder == 'src' else None
            if header:
                headers[(name, header.group(1))] += 1
            elif 'adapted from' in line.lower():
                errors.append(f'{name}:{number}: unrecognized adapted header')
            elif markers.search(line):
                errors.append(f'{name}:{number}: unlisted attribution marker')
if headers != listed:
    errors.append(f'adapted headers and notice rows differ: headers={dict(headers)}, rows={dict(listed)}')
if any(count != 1 for count in listed.values()) or any(count != 1 for count in headers.values()):
    errors.append('adapted headers and notice rows must each occur once')
if errors:
    sys.exit('\n'.join(errors))
PY
package_list=$(cargo package --list --allow-dirty)
package_list=$(printf '%s\n' "$package_list" | tr -d '\r' | tr '\\' '/')
for required in LICENSE LICENSES/Apache-2.0.txt THIRD_PARTY_NOTICES.md; do
    if ! printf '%s\n' "$package_list" | grep -Fx "$required" >/dev/null; then
        printf 'missing package file: %s\n' "$required" >&2
        exit 1
    fi
done
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    history=$(git log --format=%B)
    if printf '%s\n' "$history" | grep -iE 'co-authored-by|generated with|noreply@anthropic' >/dev/null; then
        printf '%s\n' 'disallowed attribution in git history' >&2
        exit 1
    fi
else
    printf '%s\n' 'Not a git repository; skipping history check.'
fi
printf '%s\n' 'Notice checks passed.'
