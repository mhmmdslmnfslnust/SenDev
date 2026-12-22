"""Runs the policy engine against one of the canned scenarios in
demo/fixtures/ and (optionally) regenerates a local dashboard preview --
useful for rehearsing the presentation without needing Docker, a real
GitHub Actions run, or an internet connection.

Usage:
    python demo/simulate_run.py secret-leak
    python demo/simulate_run.py --list
    python demo/simulate_run.py sql-injection-and-vuln-deps --dashboard
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent.parent
FIXTURES_DIR = Path(__file__).parent / "fixtures"
DEMO_RUNS_DIR = Path(__file__).parent / "local-dashboard-data" / "runs"
DEMO_REQUIREMENTS = Path(__file__).parent / "local-dashboard-data" / "requirements.txt"


def list_scenarios():
    return sorted(p.name for p in FIXTURES_DIR.iterdir() if p.is_dir())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scenario", nargs="?")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--dashboard", action="store_true", help="also regenerate demo/local-dashboard-data site")
    args = parser.parse_args()

    if args.list or not args.scenario:
        print("Available scenarios:")
        for name in list_scenarios():
            print(f"  - {name}")
        return

    if args.scenario not in list_scenarios():
        print(f"Unknown scenario '{args.scenario}'. Use --list to see options.", file=sys.stderr)
        sys.exit(2)

    DEMO_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    DEMO_REQUIREMENTS.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / "app" / "requirements.txt", DEMO_REQUIREMENTS)

    # Give every local demo run a distinct fake commit/run id (based on the
    # scenario name + current time) so repeated runs accumulate in the local
    # dashboard preview instead of overwriting each other like a real
    # "local, no GITHUB_SHA" run otherwise would.
    fake_sha = hashlib.sha1(f"{args.scenario}-{time.time()}".encode()).hexdigest()
    env = {
        **os.environ,
        "GITHUB_SHA": fake_sha,
        "GITHUB_RUN_ID": str(int(time.time())),
        "GITHUB_REF_NAME": f"demo/{args.scenario}",
        "GITHUB_REPOSITORY": "local/demo",
        "GITHUB_ACTOR": "demo-user",
    }

    subprocess.run(
        [
            sys.executable,
            "-m",
            "engine.run_engine",
            "--results-dir",
            str(FIXTURES_DIR / args.scenario),
            "--requirements",
            str(DEMO_REQUIREMENTS),
            "--runs-dir",
            str(DEMO_RUNS_DIR),
        ],
        cwd=ROOT,
        env=env,
        check=False,
    )

    if args.dashboard:
        subprocess.run(
            [
                sys.executable,
                "dashboard/generate_dashboard.py",
                "--runs-dir",
                str(DEMO_RUNS_DIR),
                "--out",
                str(Path(__file__).parent / "local-dashboard-data" / "site"),
            ],
            cwd=ROOT,
            check=False,
        )
        print(
            f"\nDashboard written to demo/local-dashboard-data/site/index.html"
            f"\nServe it with: python -m http.server --directory demo/local-dashboard-data/site 8000"
        )


if __name__ == "__main__":
    main()
