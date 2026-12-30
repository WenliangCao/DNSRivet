"""Negative controls for the verifier itself. No Rust build is needed."""
import unittest

from preserve import preserve
from runner import evidence, resolve


class MutationEvidence(unittest.TestCase):
    failure = ('test cache::expiry ... FAILED\n'
               'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;\n')

    def test_only_the_designated_failure_is_a_detection(self):
        expected = ('cache::expiry',)
        _, failed = evidence(101, self.failure, expected)
        self.assertEqual(failed, set(expected))
        _, survived = evidence(0, 'test cache::expiry ... ok\n'
                               'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;', expected)
        self.assertFalse(survived)
        for status, output in [
            (101, 'error: could not compile dnsrivet'),
            (101, self.failure + 'error: could not compile another target'),
            (101, self.failure.replace('cache::expiry', 'unrelated')),
            (101, self.failure.splitlines()[0]),
            (0, self.failure),
            (-9, self.failure),
            (0, 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured;'),
            (0, 'test cache::expiry ... ignored, disabled\n'
                'test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured;'),
        ]:
            with self.subTest(status=status, output=output), self.assertRaises(SystemExit):
                evidence(status, output, expected)

    def test_a_witness_can_move_but_cannot_disappear_or_become_ambiguous(self):
        for ran in [set(), {'new::expiry', 'other::expiry'}]:
            with self.assertRaises(SystemExit):
                resolve(('expiry',), ran)
        self.assertEqual(resolve(('expiry',), {'new::expiry'}), ('new::expiry',))

    def test_regressions_survive_adapter_moves_and_block_altered_expectations(self):
        baseline = {
            'check.py': 'CONTROLS = {"module": {"expiry": ("a", "b")}}',
            'history.py': 'HISTORY = [("expiry", "id")]',
            'corpus.jsonl': '{"id":"ttl", "hit":false}',
            'regressions.tsv': 'id\tarea\tissues\tguarantee\tchecks\nx\tCACHE\t1\texpires\told',
        }
        moved = {path: value.replace('module', 'new').replace('old', 'new')
                 for path, value in baseline.items()}
        preserve(baseline.get, moved.get)
        for path, replacement in [('check.py', 'CONTROLS = {}'), ('history.py', 'HISTORY = []'),
                                  ('corpus.jsonl', '{"id":"ttl", "hit":true}'), ('regressions.tsv', '')]:
            with self.subTest(path=path), self.assertRaises(SystemExit):
                preserve(baseline.get, (moved | {path: replacement}).get)


if __name__ == '__main__':
    unittest.main()
