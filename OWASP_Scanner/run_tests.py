"""
run_tests.py - Test Suite Runner
================================

Script to run all tests and generate coverage reports.

Usage:
    python run_tests.py                    # Run all tests
    python run_tests.py --coverage         # Run tests with coverage report
    python run_tests.py --verbose          # Run tests with verbose output
    python run_tests.py tests/test_scanner.py  # Run specific test file
"""

import sys
import unittest
import argparse
from pathlib import Path

# Add current directory to path
sys.path.insert(0, str(Path(__file__).parent))


def run_all_tests(verbose=False, coverage=False):
    """
    Run all test files in the tests directory.
    
    Args:
        verbose: Print verbose output
        coverage: Generate coverage report
        
    Returns:
        Test result summary
    """
    test_loader = unittest.TestLoader()
    test_suite = test_loader.discover('tests', pattern='test_*.py')
    
    runner = unittest.TextTestRunner(verbosity=2 if verbose else 1)
    result = runner.run(test_suite)
    
    return result


def run_specific_test(test_file, verbose=False):
    """
    Run a specific test file.
    
    Args:
        test_file: Path to test file
        verbose: Print verbose output
        
    Returns:
        Test result summary
    """
    test_loader = unittest.TestLoader()
    test_suite = test_loader.loadTestsFromName(test_file)
    
    runner = unittest.TextTestRunner(verbosity=2 if verbose else 1)
    result = runner.run(test_suite)
    
    return result


def generate_coverage_report():
    """
    Generate code coverage report (requires coverage package).
    """
    try:
        import coverage
        
        cov = coverage.Coverage()
        cov.start()
        
        test_loader = unittest.TestLoader()
        test_suite = test_loader.discover('tests', pattern='test_*.py')
        runner = unittest.TextTestRunner(verbosity=1)
        runner.run(test_suite)
        
        cov.stop()
        cov.save()
        
        print("\n" + "="*70)
        print("CODE COVERAGE REPORT")
        print("="*70)
        cov.report()
        
        # Generate HTML report
        cov.html_report(directory='htmlcov')
        print("\n✓ HTML coverage report generated in htmlcov/")
        
    except ImportError:
        print("✗ Coverage package not installed. Install with: pip install coverage")


def print_test_summary(result):
    """Print test execution summary."""
    print("\n" + "="*70)
    print("TEST EXECUTION SUMMARY")
    print("="*70)
    print(f"Tests Run:      {result.testsRun}")
    print(f"Successes:      {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures:       {len(result.failures)}")
    print(f"Errors:         {len(result.errors)}")
    print(f"Skipped:        {len(result.skipped)}")
    print("="*70)
    
    if result.wasSuccessful():
        print("✓ All tests passed!")
        return 0
    else:
        print("✗ Some tests failed!")
        return 1


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Run test suite for OWASP Scanner'
    )
    parser.add_argument(
        'test_file',
        nargs='?',
        help='Specific test file to run (optional)'
    )
    parser.add_argument(
        '--coverage',
        action='store_true',
        help='Generate coverage report'
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Verbose output'
    )
    
    args = parser.parse_args()
    
    print("="*70)
    print("OWASP WEB VULNERABILITY SCANNER - TEST SUITE")
    print("="*70 + "\n")
    
    if args.coverage:
        generate_coverage_report()
    elif args.test_file:
        print(f"Running tests from: {args.test_file}\n")
        result = run_specific_test(args.test_file, args.verbose)
        return print_test_summary(result)
    else:
        print("Running all tests...\n")
        result = run_all_tests(args.verbose, args.coverage)
        return print_test_summary(result)


if __name__ == '__main__':
    sys.exit(main() or 0)
