#!/usr/bin/env python3
"""The engine's boundary: what it exports, and what its users may include."""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
errors = []

declared, android = set(), set()
for header in sorted((root / 'include').glob('*.h')):
    text = re.sub(r'/\*.*?\*/|//[^\n]*', '', header.read_text(encoding='utf-8'), flags=re.S)
    text = re.sub(r'^\s*#\s*define\b.*$', '', text, flags=re.M)
    only = ''.join(re.findall(r'#if defined\(__ANDROID__\)(.*?)#endif', text, flags=re.S))
    names = r'FASTP2P_API\b[^;]*?\b(fastp2p_\w+)\s*\('
    android.update(re.findall(names, only))
    declared.update(re.findall(names, text))
exported = [line[1:] for line in (root / 'src/fastp2p.exports').read_text().split()]
if len(exported) != len(set(exported)):
    errors.append('src/fastp2p.exports lists a function twice')
for name in sorted(declared - android - set(exported)):
    errors.append(f'{name} is public but missing from src/fastp2p.exports')
for name in sorted(set(exported) - declared):
    errors.append(f'{name} is exported but no public header declares it')

internal = {p.name for d in ('src', 'core') for p in (root / d).rglob('*.h')}
users = [p for d in ('app', 'common', 'android/jni', 'examples')
         for p in sorted((root / d).glob('*.[ch]'))]
for path in users:
    for name in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(encoding='utf-8'), flags=re.M):
        if Path(name).name in internal:
            errors.append(f'{path.relative_to(root)} includes the internal header {name}')

print('\n'.join(errors) or f'{len(declared)} public functions, {len(users)} files checked')
sys.exit(bool(errors))
