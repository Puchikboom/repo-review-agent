"""Offline read-only repository review prototype. No LLM/API calls."""
from __future__ import annotations
import argparse
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

IGNORE = {'.git', 'node_modules', 'vendor', '.venv', 'dist', 'build', '__pycache__'}
EXTENSIONS = {'.py', '.js', '.ts', '.tsx', '.jsx', '.php', '.env', '.json', '.yml', '.yaml'}
RULES = (
    ('php-debug', re.compile(r'\b(?:var_dump|print_r)\s*\('), 'low', 'Debug output in PHP'),
    ('python-debug', re.compile(r'\bbreakpoint\s*\('), 'low', 'Interactive debug hook'),
    ('js-eval', re.compile(r'\beval\s*\('), 'medium', 'Dynamic code evaluation'),
)
SECRETS = re.compile(r"""(?i)\b(?:api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['"]([^'"]{12,})['"]""")

@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    note: str

def inspect(root: Path) -> dict:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Expected directory')
    findings = []
    scanned = 0
    skipped = []
    for directory, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = sorted(d for d in directories if d not in IGNORE and not (Path(directory)/d).is_symlink())
        for filename in sorted(filenames):
            p = Path(directory)/filename
            is_env = filename == '.env' or filename.startswith('.env.') or p.suffix.lower() == '.env'
            if p.is_symlink() or not p.is_file() or (not is_env and p.suffix.lower() not in EXTENSIONS):
                continue
            relative = p.relative_to(root).as_posix()
            if scanned >= 200:
                skipped.append('200 file limit reached')
                break
            try:
                if p.stat().st_size > 131072:
                    skipped.append(relative + ': too large')
                    continue
                with p.open('rb') as handle:
                    payload = handle.read(131073)
                if len(payload) > 131072:
                    skipped.append(relative + ': too large')
                    continue
                source = payload.decode('utf-8')
            except (OSError, UnicodeError):
                skipped.append(relative + ': unreadable')
                continue
            scanned += 1
            for lineno, line in enumerate(source.splitlines(), 1):
                # Never include source content or credential values in the report.
                if SECRETS.search(line):
                    findings.append(Finding(relative, lineno, 'possible-secret', 'high', 'Review value privately and rotate if genuine'))
                if not is_env:
                    for rule, regex, severity, note in RULES:
                        if regex.search(line):
                            findings.append(Finding(relative, lineno, rule, severity, note))
        if scanned >= 200:
            break
    findings.sort(key=lambda f: (f.file, f.line, f.rule))
    return {'status': 'needs_human_review', 'read_only': True, 'scanned': scanned,
            'findings': [asdict(f) for f in findings], 'skipped': skipped,
            'disclaimer': 'Heuristics are not proof of a vulnerability; no files changed.'}

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.directory), indent=2))
