"""Gate PR-head Rust line coverage using LLVM's LCOV export (run at repo root)."""
import os
import re
import subprocess
import sys
from pathlib import Path


def load_report(report):
    files = {}
    name = None
    with open(report, encoding='utf-8') as stream:
        for row in stream:
            tag, _, value = row.rstrip('\n').partition(':')
            if tag == 'SF':
                if name is not None or not value:
                    raise ValueError('incomplete LCOV record')
                name = os.path.relpath(os.path.realpath(value))
                lines = {}
                found = hit = None
            elif tag == 'DA':
                fields = value.split(',')
                if len(fields) not in (2, 3) or not fields[-1]:
                    raise ValueError('invalid LCOV line fields')
                # LCOV permits an optional checksum after the execution count.
                number, count = map(int, fields[:2])
                if name is None or number <= 0 or count < 0 or number in lines:
                    raise ValueError('invalid LCOV line')
                lines[number] = count > 0
            elif tag == 'LF':
                found = int(value)
            elif tag == 'LH':
                hit = int(value)
            elif tag == 'end_of_record':
                # LLVM sums function summaries for LF/LH; closures can share
                # physical lines. Only DA rows identify unique line numbers.
                if (name is None or name in files or found is None or hit is None
                        or not 0 <= hit <= found or (found and not lines)):
                    raise ValueError(f'inconsistent LCOV record: {name}')
                files[name] = lines
                name = None
    if name is not None or not any(files.values()):
        raise ValueError('empty or incomplete LCOV report')
    return files


def git(*args):
    return subprocess.check_output(['git', '--literal-pathspecs', *args]).decode(errors='surrogateescape')


def changes(base):
    ancestor = git('merge-base', '--', base, 'HEAD').strip()
    # NUL-delimited names avoid Git's quoting. Compare renamed blobs directly
    # so unchanged lines do not count even if the destination moved directories.
    fields = iter(git('diff', '-M', '--name-status', '-z', ancestor, 'HEAD', '--').split('\0'))
    for status in fields:
        if not status:
            break
        old = next(fields)
        path = next(fields) if status.startswith('R') else old
        if status == 'D' or not path.endswith('.rs'):
            continue
        revisions = [ancestor, 'HEAD', '--', path]
        if status.startswith('R') and old.endswith('.rs'):
            revisions = [f'{ancestor}:{old}', f'HEAD:{path}']
        patch = git('diff', '--no-renames', '--no-ext-diff', '--no-textconv',
                    '--no-color', '--text', '-U0', '--inter-hunk-context=0', *revisions)
        for start, size in re.findall(r'^@@ -[0-9,]+ \+(\d+)(?:,(\d+))? @@', patch, re.M):
            if size != '0':
                yield path, range(int(start), int(start) + int(size or 1))


def check(report, base):
    files = load_report(report)
    total = 0
    missed = []
    for path, added in changes(base):
        if path not in files:
            raise ValueError(f'missing LCOV record: {path}')
        for number in added:
            if number in files[path]:
                total += 1
                if not files[path][number]:
                    missed.append(f'{path}:{number}')
    covered = total - len(missed)
    percent = f'{100 * covered / total:.2f}%' if total else 'not applicable'
    print(f'Changed executable Rust lines: {covered}/{total} ({percent}; minimum 90%)')
    for location in missed:
        print(f'Uncovered: {location}')
    return int(100 * covered < 90 * total)


if __name__ == '__main__':
    try:
        if len(sys.argv) != 3:
            raise ValueError('usage: changed_coverage.py REPORT BASE_SHA')
        sys.exit(check(Path(sys.argv[1]), sys.argv[2]))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f'Coverage unavailable: {error}', file=sys.stderr)
        sys.exit(2)
