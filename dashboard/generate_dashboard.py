"""Builds a static dashboard site from data/runs/index.json + per-run JSON.

The workflow regenerates and redeploys this (to GitHub Pages) after every
pipeline run, so the dashboard itself is continuously delivered the same
way the app is -- it stays a read-only, always-current view of "what has
been blocked, quarantined, auto-fixed or accepted, and why" without
needing a server to keep running during the presentation.

Usage:
    python dashboard/generate_dashboard.py --runs-dir data/runs --out site
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path

HERE = Path(__file__).parent


def load_runs(runs_dir: Path):
    """Every run is one self-contained JSON file; just read them all.

    No index to go stale or get overwritten by a concurrent CI job -
    each file is append-only history.
    """
    if not runs_dir.exists():
        return []

    runs = []
    for path in sorted(runs_dir.glob("*.json")):
        try:
            runs.append(json.loads(path.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            continue

    runs.sort(key=lambda r: r["timestamp"], reverse=True)
    return runs


def build(runs_dir: Path, out_dir: Path):
    runs = load_runs(runs_dir)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "static").mkdir(exist_ok=True)

    shutil.copy(HERE / "static" / "dashboard.css", out_dir / "static" / "dashboard.css")
    shutil.copy(HERE / "static" / "dashboard.js", out_dir / "static" / "dashboard.js")
    shutil.copy(HERE / "static" / "logo-mark.svg", out_dir / "static" / "logo-mark.svg")

    data_js = "window.__RUNS__ = " + json.dumps(runs) + ";"
    (out_dir / "static" / "data.js").write_text(data_js, encoding="utf-8")

    template = (HERE / "templates" / "index.html").read_text(encoding="utf-8")
    (out_dir / "index.html").write_text(template, encoding="utf-8")

    print(f"Wrote dashboard for {len(runs)} run(s) to {out_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs-dir", default="data/runs")
    parser.add_argument("--out", default="site")
    args = parser.parse_args()
    build(Path(args.runs_dir), Path(args.out))
