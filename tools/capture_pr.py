"""Capture a pull request's GitHub status and checks in a private local receipt."""

import argparse
import json
import os
from datetime import datetime, timezone
import subprocess
from pathlib import Path

from api.services.storage import atomic_write

REPOSITORY = "Sharv619/scrapper"
ROOT = Path(__file__).resolve().parents[1]
FIELDS = "number,url,state,isDraft,baseRefName,headRefOid,mergeCommit,files,statusCheckRollup"


def capture(number: int, directory: Path) -> Path:
    # Request only metadata. Do not fetch patches, discussion, or check logs.
    result = subprocess.run(
        ["gh", "pr", "view", str(number), "--repo", f"github.com/{REPOSITORY}",
         "--json", FIELDS],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "GH_PROMPT_DISABLED": "1"},
    )
    source = json.loads(result.stdout)
    url = f"https://github.com/{REPOSITORY}/pull/{number}"
    if source["number"] != number or source["url"].casefold() != url.casefold():
        raise ValueError("GitHub returned an unexpected pull request")
    receipt = {
        "schema_version": 1,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "repository": REPOSITORY,
        "number": number,
        "url": url,
        "state": source["state"],
        "draft": source["isDraft"],
        "base_branch": source["baseRefName"],
        "head_sha": source["headRefOid"],
        "merge_sha": (source["mergeCommit"] or {}).get("oid"),
        "changed_files": [
            {key: entry[key] for key in ("path", "additions", "deletions")}
            for entry in source["files"]
        ],
        "checks": [
            {key: entry[key] for key in ("name", "status", "conclusion", "context", "state") if key in entry}
            for entry in source["statusCheckRollup"]
        ],
    }
    path = directory / f"pr-{number}.json"
    atomic_write(path, (json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("number", type=int, help="Pull request number in Sharv619/scrapper")
    args = parser.parse_args()
    if args.number < 1:
        parser.error("number must be positive")
    try:
        path = capture(args.number, ROOT / ".launchpad" / "pr_receipts")
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
        parser.exit(1, "Could not capture the PR. Check that GitHub CLI is installed and has access, and that the receipt directory is writable.\n")
    print(path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
