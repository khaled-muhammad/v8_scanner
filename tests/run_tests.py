#!/usr/bin/env python3
"""
Test runner for V8 Scanner.
Run this script to execute all tests or a specific test category.
"""

import os
import sys
import unittest
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))


def run_tests(pattern=None):
    """
    Run tests matching the given pattern.

    Args:
        pattern: Test pattern to match (e.g., 'test_utils.*')
    """
    if pattern:
        print(f"Running tests matching pattern: {pattern}")
        suite = unittest.defaultTestLoader.discover(".", pattern=pattern)
    else:
        print("Running all tests")
        suite = unittest.defaultTestLoader.discover(".")

    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return result


if __name__ == "__main__":
    os.chdir(os.path.dirname(__file__))

    if len(sys.argv) > 1:
        # Run specific tests
        pattern = sys.argv[1]
        result = run_tests(pattern)
    else:
        # Run all tests
        result = run_tests()

    # Return appropriate exit code
    if result.wasSuccessful():
        print("\nAll tests passed!")
        sys.exit(0)
    else:
        print(f"\nTest failures: {len(result.failures)}")
        print(f"Test errors: {len(result.errors)}")
        sys.exit(1)

