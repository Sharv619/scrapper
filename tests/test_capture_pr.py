import json
import subprocess

import pytest

from tools import capture_pr


def test_capture_keeps_only_review_metadata_and_preserves_receipt_on_failure(tmp_path, monkeypatch):
    response = {
        "number": 1,
        "url": "https://github.com/Sharv619/scrapper/pull/1",
        "state": "MERGED",
        "isDraft": False,
        "baseRefName": "main",
        "headRefOid": "1" * 40,
        "mergeCommit": {"oid": "2" * 40},
        "files": [{"path": "example.py", "additions": 3, "deletions": 0}],
        "statusCheckRollup": [{
            "name": "Synthetic CI", "status": "COMPLETED", "conclusion": "SUCCESS",
            "detailsUrl": "https://example.invalid/synthetic-private-check-url",
        }],
        "body": "synthetic review text",
    }

    def fake_gh(command, **kwargs):
        assert command[:6] == ["gh", "pr", "view", "1", "--repo", "github.com/Sharv619/scrapper"]
        assert "body" not in command[-1].split(",")
        return subprocess.CompletedProcess(command, 0, json.dumps(response), "")

    monkeypatch.setattr(capture_pr.subprocess, "run", fake_gh)
    path = capture_pr.capture(1, tmp_path)
    assert path.name == "pr-1.json"
    assert path.stat().st_mode & 0o777 == 0o600
    saved = path.read_text()
    receipt = json.loads(saved)
    assert receipt["state"] == "MERGED"
    assert receipt["merge_sha"] == "2" * 40
    assert receipt["changed_files"] == response["files"]
    assert receipt["checks"] == [{"name": "Synthetic CI", "status": "COMPLETED", "conclusion": "SUCCESS"}]
    assert "synthetic review text" not in saved

    response["number"] = 2
    with pytest.raises(ValueError, match="unexpected pull request"):
        capture_pr.capture(1, tmp_path)
    assert path.read_text() == saved
