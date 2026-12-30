"""Run the current Rust adapter and isolated, named production mutations."""
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def cargo(root, *args, timeout=600):
    version = subprocess.check_output(['cargo', '-V'], cwd=root, text=True).strip()
    if os.environ.get('GITHUB_ACTIONS') != 'true' and 'huacnlee/cargo' not in version:
        raise SystemExit(f'expected huacnlee/cargo, got {version}')
    # A timed out test may outlive Cargo and keep its stdout pipe open.
    process = subprocess.Popen(['cargo', *args], cwd=root, start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        output = process.communicate(timeout=timeout)[0]
    except BaseException:
        with suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    return process.returncode, output


def evidence(status, output, expected=()):
    """Only a completed libtest failure on an intended witness counts as detection."""
    rows = re.findall(r'^test (\S+) \.\.\. (ok|FAILED|ignored)(?:, .*)?$', output, re.M)
    summaries = re.findall(r'^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;',
                           output, re.M)
    counts = [sum(result == kind for _, result in rows) for kind in ('ok', 'FAILED', 'ignored')]
    completed = [sum(map(int, group)) for group in zip(*summaries)]
    ran = {name for name, result in rows if result != 'ignored'}
    failed = {name for name, result in rows if result == 'FAILED'}
    ignored = [name for name, result in rows if result == 'ignored'
               and not name.split('::')[-1].startswith(('live_', 'benchmark_'))]
    if (not ran or counts != completed or ignored or (expected and ran != set(expected))
            or status != (101 if failed else 0) or (failed and not expected)
            or 'could not compile' in output or 'process didn\'t exit successfully' in output):
        raise SystemExit(f'{output}\nInvalid test evidence: exit {status}, expected {expected}, '
                         f'unexpected ignores {ignored}')
    return ran, failed


def tests(root, names=(), *, mutation=False, pattern=None):
    target = ('--all-targets',)
    if pattern or (names and all('::' in name for name in names)):
        target = ('--bin', 'dnsrivet')
    filters = (pattern,) if pattern else ('--exact', *names) if names else ()
    status, output = cargo(root, 'test', '--locked', '--no-fail-fast', *target, '--',
                           '--format', 'pretty', *filters, timeout=120 if mutation else 600)
    ran, failed = evidence(status, output, names)
    if mutation:
        return failed
    if failed:
        raise SystemExit(output)
    print('\n'.join(line for line in output.splitlines() if line.startswith('test result:')), flush=True)
    return ran


@dataclass(frozen=True)
class Mutation:
    name: str
    path: Path
    old: str
    new: str
    witnesses: tuple[str, ...]

    def source(self):
        code = (ROOT / self.path).read_text()
        production = re.split(r'(?m)^mod (?:audit_)?tests \{', code, 1)[0]
        if not self.old or self.old == self.new or production.count(self.old) != 1:
            raise SystemExit(f'Review {self.name}: expected one production edit in {self.path}')
        return code.replace(self.old, self.new, 1)


@contextmanager
def scratch_copy():
    git = subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=ROOT, text=True)
    root = Path(git.strip()) / 'dnsrivet-checks'
    root.mkdir(exist_ok=True)
    # Claim this source tree exclusively. Cargo owns its output across runs.
    source = root / 'src'
    source.mkdir()
    owned = [source]
    try:
        shutil.copytree(ROOT / 'src', source, dirs_exist_ok=True)
        for name in ('Cargo.toml', 'Cargo.lock', 'example.config.toml', 'tests', 'scripts',
                     'packaging', '.cargo', 'verification'):
            item = root / name
            if item.exists() or item.is_symlink():
                raise SystemExit(f'Unexpected scratch input: {item}')
            owned.append(item)
            if (ROOT / name).is_dir():
                shutil.copytree(ROOT / name, item)
            else:
                shutil.copyfile(ROOT / name, item)
        yield root
    finally:
        for item in reversed(owned):
            if item.is_dir():
                shutil.rmtree(item)
            else:
                item.unlink(missing_ok=True)


def resolve(names, ran):
    """Ledger selectors can survive module moves. Ambiguous selectors must qualify."""
    selected = []
    for name in names:
        matches = [test for test in ran if test == name or test.endswith('::' + name)]
        if len(matches) != 1:
            raise SystemExit(f'Expected one executed test for {name}, got {matches}')
        selected.append(matches[0])
    return tuple(selected)


def mutate(edits, ran):
    targets = {edit.name: resolve(edit.witnesses, ran) for edit in edits}
    if not edits or len(targets) != len(edits) or not all(targets.values()):
        raise SystemExit('Mutations need unique names and nonempty witnesses')
    witnesses = sorted({test for group in targets.values() for test in group})
    results = {}
    with scratch_copy() as root:
        tests(root, witnesses)
        for edit in edits:
            path = root / edit.path
            original = path.read_bytes()
            try:
                path.write_text(edit.source())
                failures = tests(root, targets[edit.name], mutation=True)
            finally:
                path.write_bytes(original)
            results[edit.name] = sorted(failures)
            print(f'{edit.name}: {", ".join(results[edit.name]) or "SURVIVED"}', flush=True)
        tests(root, witnesses)
    return results
