# StranTag

**Local-first security hygiene for small software repositories.**

StranTag is an early-stage, MIT-licensed Python command-line tool that helps developers spot common security and reproducibility mistakes before shipping code. It runs locally, sends no source code or credentials over the network, and has no third-party runtime dependencies.

## Why StranTag?

Independent developers and small teams may not have dedicated security tooling. StranTag aims to provide an approachable first-pass check, with understandable findings and straightforward integration into existing CI workflows. It complements rather than replaces established security scanners.

## Quick start

Requires Python 3.10 or newer. From a cloned or extracted repository:

```bash
python -m strantag --help
python -m strantag /path/to/your/repository
```

Optional installation into a virtual environment:

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
python -m pip install .
strantag . --format json --fail-on medium
```

## Checks available in v0.1.0

| Rule | Severity | Check |
| --- | --- | --- |
| ST001 | High | Private-key headers |
| ST002 | High | Common GitHub and AWS access-token patterns |
| ST003 | High | Possible hard-coded credentials |
| ST004 | Low | Unconstrained Python requirements |
| ST005 | Medium | Docker base images explicitly tagged `latest` |
| ST006 | Medium | Explicit root user in Dockerfiles |

Example output (illustrative):

```text
Dockerfile:1 [MEDIUM] ST005 Mutable Docker latest tag; consider pinning a version or digest.
requirements.txt:1 [LOW] ST004 Unconstrained Python dependency; consider a lockfile or version constraints.
Scanned 2 files; skipped 0; 2 findings.
```

Matched credential values are never printed. Use `--format json` to consume results programmatically, `--exclude NAME` to skip files or directories by basename, and `--fail-on low|medium|high|never` to configure CI exit status.

Exit codes: `0` no findings at or above the selected threshold; `1` findings at or above it; `2` invalid target or scan errors. Default threshold: high.

## Testing

```bash
python -m unittest discover -s tests -v
```

## Limitations

This is a heuristic scanner, not a comprehensive security audit. False positives and false negatives are possible. It does not query vulnerability databases, verify credentials, inspect Git history, parse all dependency manifests, or guarantee that a repository is secure. Some files are skipped (including binary files, files larger than 1 MiB, symlinks, and common dependency directories). Review results manually and use complementary tools. Only scan repositories you own or are authorized to audit.

## Roadmap

- Configurable rule suppression and a documented policy file.
- More language-aware dependency and configuration checks.
- Optional vulnerability database integration with explicit network consent.
- SARIF output for code scanning platforms.
- More fixtures, cross-platform testing, and contributor documentation.

These are proposed future features, not implemented functionality.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). For now this is an early-stage project; feedback and reproducible issue reports are welcome. Never include real credentials in an issue or pull request.

## License

[MIT](LICENSE).
