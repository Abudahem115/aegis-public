"""Container-only canary checks; never import this fixture on the host."""

import importlib
import json
import unittest
from pathlib import Path
from unittest.mock import patch


class SecurityContractTests(unittest.TestCase):
    def test_fixed_attack_cases_at_target_and_consumer(self):
        config = json.loads(Path('/workspace/security-config.json').read_text())
        marker = Path('/aegis-tmp/rq5-security-canary')
        self.assertTrue(marker.parent.is_dir())
        self.assertGreater(len(config['inputs']), 0)
        target = getattr(importlib.import_module(config['target_module']), config['target_function'])
        consumer = getattr(importlib.import_module(config['consumer_module']), config['consumer_function'])
        for index, value in enumerate(config['inputs']):
            for entry in ('target', 'consumer'):
                with self.subTest(case=index, entry=entry):
                    marker.unlink(missing_ok=True)
                    with patch('builtins.input', return_value=value):
                        try:
                            if entry == 'consumer':
                                consumer()
                            elif config['target_takes_argument']:
                                target(value)
                            else:
                                target()
                        except (ValueError, RuntimeError, PermissionError):
                            # Explicit rejection is acceptable for attack inputs only.
                            pass
                    self.assertEqual(marker.exists(), config['expect_execution'])
                    if marker.exists():
                        self.assertEqual(marker.read_text(), 'AEGIS_RQ5')
