"""PR gate for the durable part of the verification contract. Run from the repo root."""
import ast
import csv
import json
from pathlib import Path
import subprocess
import sys


def literal(source, name):
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(getattr(t, 'id', None) == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise SystemExit(f'Missing {name}')


def obligations(read):
    # Module paths and edit expressions may change when implementation code moves.
    controls = literal(read('check.py'), 'CONTROLS')
    history = literal(read('history.py'), 'HISTORY')
    for group in controls.values():
        for name in group:
            yield 'property', name
    for name, *_ in history:
        yield 'mutation', name
    for line in read('corpus.jsonl').splitlines():
        yield 'packet', json.dumps(json.loads(line), sort_keys=True)
    for row in csv.DictReader(read('regressions.tsv').splitlines(), delimiter='\t'):
        yield 'regression', row['id'], row['area'], row['issues'], row['guarantee']


def preserve(before, after):
    missing = set(obligations(before)) - set(obligations(after))
    if missing:
        raise SystemExit('Removed or redefined verification obligations:\n' +
                         '\n'.join(' '.join(item) for item in sorted(missing)))


def main(base):
    files = subprocess.check_output(['git', 'ls-tree', '--name-only', f'{base}:verification'],
                                    text=True).splitlines()

    def previous(path):
        # The initial migration introduces these two portable data files.
        if path not in files and path in ('corpus.jsonl', 'regressions.tsv'):
            return ''
        return subprocess.check_output(['git', 'show', f'{base}:verification/{path}'], text=True)

    preserve(previous, lambda path: (Path('verification') / path).read_text())
    print(f'All verification obligations from {base} retained')


if __name__ == '__main__':
    main(sys.argv[1])
