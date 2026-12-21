import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from review import inspect

class InspectTests(unittest.TestCase):
    def test_secret_redaction_and_read_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'main.js'
            p.write_text('const api_key = "test_private_value_123";\neval(input);\n')
            report = inspect(Path(d))
            self.assertEqual([x['rule'] for x in report['findings']], ['possible-secret', 'js-eval'])
            self.assertNotIn('test_private_value_123', repr(report))
            self.assertIn('eval(input)', p.read_text())
            self.assertTrue(report['read_only'])

    def test_skip_symlinks_and_dependencies(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as ext:
            root = Path(d)
            (root / 'node_modules').mkdir()
            (root / 'node_modules' / 'x.js').write_text('eval(x)')
            (Path(ext) / 'x.php').write_text('var_dump($x)')
            (root / 'linked.php').symlink_to(Path(ext) / 'x.php')
            (root / 'safe.py').write_text('print("hi")')
            self.assertEqual(inspect(root)['scanned'], 1)
            self.assertEqual(inspect(root)['findings'], [])

    def test_debug_rule(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / 'a.php').write_text('<?php var_dump($x);')
            self.assertEqual(inspect(Path(d))['findings'][0]['rule'], 'php-debug')

if __name__ == '__main__':
    unittest.main()
