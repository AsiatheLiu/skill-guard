import sys
from pathlib import Path
import unittest

tests = Path(__file__).resolve().parent
library = tests.parent/"skill-guard/scripts"
sys.path[:0] = [str(library), str(tests)]
import rule_engine, safe_input
for module in [rule_engine, safe_input]:
    assert Path(module.__file__).parent == library
suite = unittest.TestLoader().discover(str(tests), pattern="test_*.py")
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)

