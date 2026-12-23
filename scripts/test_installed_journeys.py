"""The installed journeys' own controls, which live beside the drivers and judges they check
(scripts/e2e/installed/test_*.py), collected into the scripts suite."""

from pathlib import Path
import unittest

INSTALLED = Path(__file__).resolve().parent / "e2e" / "installed"


def load_tests(loader, tests, pattern):
    # Older Python loaders leave the new top-level directory set after discover.
    installed_loader = unittest.TestLoader()
    installed_loader.testNamePatterns = loader.testNamePatterns
    return installed_loader.discover(
        str(INSTALLED), pattern="test_*.py", top_level_dir=str(INSTALLED)
    )


if __name__ == "__main__":
    unittest.main()
