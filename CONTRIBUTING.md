# Contributing

Open an issue describing the problem, expected behavior, and a minimal reproduction using synthetic data. Never include real secrets, private source code, or customer data.

For changes, create a branch, add regression tests, run `python -m unittest discover -s tests -v`, and explain the motivation and limitations in your pull request. Keep the scanner read-only and avoid introducing network requests without explicit opt-in.
