"""Run the pinned LR11 static analysis for the specified project directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROFILE_SHA256 = "6d2f9a77b0372395072aa859ffd47f57b5851e1511da72a6c1b7ff9898ee1313"


def evaluate(report, targets):
    scanned = {p.replace("\\", "/") for p in report["paths"]["scanned"]}
    if (report["version"] != "1.188.0" or report["errors"] or
            scanned != set(targets) or not isinstance(report["results"], list)):
        return 2
    return int(bool(report["results"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path, help="Path for a new Semgrep JSON report")
    parser.add_argument("--semgrep", default="semgrep")
    args = parser.parse_args()
    project = args.project.resolve()
    output = args.output.resolve()
    profile = HERE / "security-audit.yaml"
    scope = json.loads((HERE / "scope.json").read_text(encoding="utf-8-sig"))
    targets = scope["production_sources"] + scope["test_sources"]
    if hashlib.sha256(profile.read_bytes()).hexdigest() != PROFILE_SHA256:
        raise ValueError("Unexpected profile digest")
    if output.exists():
        raise ValueError("Select a new report path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as session:
        staged = Path(session) / "result.json"
        cmd = [args.semgrep, "scan", "--oss-only", "--metrics=off",
               "--disable-version-check", "--no-git-ignore", "--no-rewrite-rule-ids",
               "--verbose", "--jobs", "1", "--config", str(profile),
               "--json", "--output", str(staged), *targets]
        run = subprocess.run(cmd, cwd=project, timeout=600)
        if not staged.is_file():
            return 2
        result = json.loads(staged.read_text(encoding="utf-8-sig"))
        with output.open("xb") as stream:
            stream.write(staged.read_bytes())
        return evaluate(result, targets) if run.returncode == 0 else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
