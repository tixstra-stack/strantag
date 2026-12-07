"""Read-only heuristic checks for repositories you own or are authorized to audit."""
from dataclasses import dataclass
from pathlib import Path
import os
import re


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanned: int
    skipped: int
    errors: list[str]


# Never include matched secret values in the resulting findings.
RULES = (
    ("ST001", "high", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"), "Private key marker; verify the file contains no real key."),
    ("ST002", "high", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16})\b"), "Possible access token; revoke if real and move to a secret store."),
    ("ST003", "high", re.compile(r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*(['\"])([^'\"\n]{12,})\1"), "Possible hard-coded credential; use environment variables or a secret store."),
)
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".pytest_cache", ".mypy_cache"}
EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".sh", ".txt", ".pem", ".key", ".go", ".rs", ".rb", ".java", ".php", ".env"}
MAX_SIZE = 1024 * 1024


def is_candidate(path: Path) -> bool:
    name = path.name.lower()
    return path.suffix.lower() in EXTENSIONS or name.startswith(".env") or name in {"dockerfile", "makefile"}


def placeholder(value: str) -> bool:
    value = value.lower()
    return any(word in value for word in ("placeholder", "your_api_key", "your-api-key", "changeme", "replace_me", "example", "dummy", "${", "<insert"))


def check_file(relative: str, content: str) -> list[Finding]:
    findings = []
    name = Path(relative).name.lower()
    for number, line in enumerate(content.splitlines(), 1):
        for rule, severity, pattern, message in RULES:
            match = pattern.search(line)
            if match and not (rule == "ST003" and placeholder(match.group(2))):
                findings.append(Finding(rule, severity, relative, number, message))
        if name.startswith("requirements") and name.endswith(".txt"):
            entry = line.split(" #", 1)[0].strip()
            if entry and not entry.startswith(("#", "-", "http:", "https:", "git+", ".", "/")):
                if re.match(r"^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?(?:\s*;.*)?$", entry):
                    findings.append(Finding("ST004", "low", relative, number, "Unconstrained Python dependency; consider a lockfile or version constraints."))
        if name == "dockerfile" and re.match(r"^\s*FROM\s+\S+:latest(?:\s|$)", line, re.I):
            findings.append(Finding("ST005", "medium", relative, number, "Mutable Docker latest tag; consider pinning a version or digest."))
        if name == "dockerfile" and re.match(r"^\s*USER\s+(?:root|0)(?:\s|$)", line, re.I):
            findings.append(Finding("ST006", "medium", relative, number, "Explicit root user; check whether elevated privileges are needed."))
    return findings


def scan(root: Path, excludes: tuple[str, ...] = ()) -> ScanResult:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Scan target must be a directory.")
    findings: list[Finding] = []
    errors: list[str] = []
    scanned = skipped = 0
    def walk_error(error: OSError) -> None:
        errors.append(f"Unable to enumerate directory: {error.filename}")
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        base = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and d not in excludes and not (base / d).is_symlink())
        for name in sorted(files):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if name in excludes or not is_candidate(path) or path.is_symlink():
                skipped += 1
                continue
            try:
                if not path.is_file() or path.stat().st_size > MAX_SIZE:
                    skipped += 1
                    continue
                with path.open("rb") as stream:
                    raw = stream.read(MAX_SIZE + 1)
                if len(raw) > MAX_SIZE or b"\x00" in raw:
                    skipped += 1
                    continue
                content = raw.decode("utf-8")
            except (OSError, UnicodeError):
                skipped += 1
                errors.append(f"Unable to read: {relative}")
                continue
            scanned += 1
            findings.extend(check_file(relative, content))
    return ScanResult(findings, scanned, skipped, errors)
