"""Offline coverage gate tests against disposable Git history."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parents[1] / 'ci' / 'changed_coverage.py'


class Coverage(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(['git', '-c', 'user.name=Fixture', '-c',
            'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', *args], cwd=self.root)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git('init', '-q')
        self.source = self.root / 'old.rs'
        self.source.write_text('fn original() {}\n' * 30)
        self.commit()
        self.base = self.git('rev-parse', 'HEAD').decode().strip()
        self.report = self.root / 'coverage.info'

    def commit(self):
        self.git('add', '*.rs')
        self.git('commit', '-qm', 'fixture')

    def check(self, code, message):
        run = subprocess.run([sys.executable, GATE, self.report, self.base], cwd=self.root,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stderr + run.stdout)
        self.assertIn(message, run.stdout + run.stderr)

    def record(self, path, hits):
        rows = ''.join(f'DA:{line},{hit}\n' for line, hit in hits.items())
        self.report.write_text(f'SF:{path}\n{rows}LF:{len(hits)}\nLH:{sum(hits.values())}\nend_of_record\n')

    def test_rename_and_boundary(self):
        new = self.source.rename(self.root / 'new name.rs')
        new.write_text(new.read_text() + 'fn added() {}\n' * 10)
        self.commit()
        for covered, code in [(9, 0), (8, 1)]:
            self.record(new, {1: 0, **{31+i: int(i < covered) for i in range(10)}})
            self.check(code, f'{covered}/10')

    def test_modified_and_missing_data(self):
        self.source.write_text('fn changed() {}\n')
        self.commit()
        self.check(2, 'coverage.info')
        self.record('other.rs', {1: 1})
        self.check(2, 'old.rs')
        self.record('old.rs', {1: 0})
        self.check(1, 'old.rs:1')
        self.report.write_text('SF:old.rs\nDA:1,1\n')
        self.check(2, 'incomplete')

    def test_overlapping_functions_share_a_physical_line(self):
        self.source.write_text('fn f() { let _ = || 1; }\n')
        self.commit()
        self.report.write_text('SF:old.rs\nDA:1,1\nLF:2\nLH:1\nend_of_record\n')
        self.check(0, '1/1')

    def test_checksum_and_extra_fields(self):
        self.source.write_text('fn changed() {}\n')
        self.commit()
        self.record('old.rs', {1: 1})
        report = self.report.read_text()
        self.report.write_text(report.replace('DA:1,1', 'DA:1,1,abc'))
        self.check(0, '1/1')
        self.report.write_text(report.replace('DA:1,1', 'DA:1,1,abc,extra'))
        self.check(2, 'Coverage unavailable')

    def test_missing_arguments(self):
        run = subprocess.run([sys.executable, GATE], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn('usage:', run.stderr)

    def test_comment_only(self):
        self.source.write_text(self.source.read_text() + '// note\n')
        self.commit()
        self.record('old.rs', {1: 0})
        self.check(0, '0/0')

    @unittest.skipUnless(os.name == 'posix', 'requires byte-oriented filesystem names')
    def test_ignores_non_unicode_non_rust_path(self):
        raw_path = os.fsencode(self.root) + b'/fixture-\xff.txt'
        with open(raw_path, 'wb') as fixture:
            fixture.write(b'fixture\n')
        self.git('add', '--', raw_path)
        self.git('commit', '-qm', 'add non-Rust fixture')
        self.record('old.rs', {1: 1})
        self.check(0, '0/0')

    def test_new_file_on_diverged_branch(self):
        self.git('checkout', '-qb', 'topic')
        (self.root / 'added.rs').write_text('fn added() {}\n')
        self.commit()
        self.git('checkout', '-q', self.base)
        self.source.write_text('fn upstream() {}\n')
        self.commit()
        self.base = self.git('rev-parse', 'HEAD').decode().strip()
        self.git('checkout', '-q', 'topic')
        self.record('added.rs', {1: 1})
        self.check(0, '1/1')
