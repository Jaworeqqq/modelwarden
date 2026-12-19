"""Check both release artifacts using fresh environments and the host's test tools."""

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def check(artifact: Path, work: Path, tag: str | None) -> None:
    print(f"Testing {artifact.name}", flush=True)
    environment = work / "env"
    venv.create(environment, with_pip=True)
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    cli = scripts / ("modelwarden.exe" if os.name == "nt" else "modelwarden")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["MODELWARDEN_INSTALLED_CLI"] = str(cli)

    def run(*args: str | Path, capture: bool = False) -> str:
        return subprocess.run(args, cwd=work, env=env, check=True, text=True,
                              stdout=subprocess.PIPE if capture else None).stdout or ""

    run(python, "-m", "pip", "install", "--no-deps", "--no-cache-dir", artifact)
    run(python, "-m", "pip", "check")
    run(python, "-I", ROOT / "tools/check_installed.py")
    run(cli, "--help")
    installed = run(python, "-I", "-m", "modelwarden", "--version", capture=True).strip()
    if run(cli, "--version", capture=True).strip() != installed:
        raise SystemExit(f"{artifact.name}: console script and module versions differ")
    if tag is not None and installed != f"modelwarden {tag.removeprefix('v')}":
        raise SystemExit(f"{artifact.name}: {installed} does not match {tag}")
    run(sys.executable, "-m", "pytest", "-q", ROOT / "tests/test_evaluation_schema.py")
    print(f"Passed: {artifact.name}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--tag")
    args = parser.parse_args()
    dist = args.dist.resolve()
    artifacts = list(dist.iterdir())
    if (len(artifacts) != 2 or not all(path.is_file() for path in artifacts)
            or len(list(dist.glob("*.whl"))) != 1 or len(list(dist.glob("*.tar.gz"))) != 1):
        parser.error("expected only one wheel and one source archive")
    for artifact in sorted(artifacts):
        with TemporaryDirectory() as temporary:
            check(artifact, Path(temporary), args.tag)


if __name__ == "__main__":
    main()
