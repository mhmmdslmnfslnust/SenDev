"""Applies an AUTO_REMEDIATE plan by bumping pinned versions in a
requirements.txt in place. The GitHub Actions workflow runs this, then
opens a pull request with the resulting diff -- the engine decides *what*
to change, the workflow handles *how* that change reaches the repo.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List


def apply_remediation(plan: List[dict], requirements_path: str | Path) -> List[str]:
    path = Path(requirements_path)
    text = path.read_text(encoding="utf-8")
    changes = []

    for item in plan:
        package = item["package"]
        fixed_version = item["fixed_version"]
        pattern = re.compile(rf"^({re.escape(package)})==([^\s#]+)", re.IGNORECASE | re.MULTILINE)

        def _replace(match, _fixed=fixed_version):
            old = match.group(0)
            new = f"{match.group(1)}=={_fixed}"
            if old != new:
                changes.append(f"{old} -> {new}")
            return new

        text = pattern.sub(_replace, text)

    path.write_text(text, encoding="utf-8")
    return changes
