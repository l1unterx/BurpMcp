"""One verification entrypoint: compile Java, run tests, and generate fixture benchmarks."""

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    subprocess.run(
        [sys.executable, "-m", "ruff", "check", "src", "tests", "scripts"],
        check=True,
        cwd=ROOT,
    )
    subprocess.run(
        [sys.executable, "-m", "ruff", "format", "--check", "src", "tests", "scripts"],
        check=True,
        cwd=ROOT,
    )
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/build.py")], check=True, cwd=ROOT
    )
    subprocess.run([sys.executable, "-m", "pytest", "-q"], check=True, cwd=ROOT)
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/benchmark.py")], check=True, cwd=ROOT
    )


if __name__ == "__main__":
    main()
