# PR #1 handoff

GitHub reports that [PR #1](https://github.com/Sharv619/scrapper/pull/1) merged into `main` at `e73a278532fe9ddec39e106bc10dc2df31c96ba2`. That commit is an ancestor of the Phase 1 branch. The PR changed one file, `tools/build_policy_corpus.py`, and added three comment lines describing the existing HTML refresh behavior. It did not implement an offline corpus build. [PR #1 file diff](https://github.com/Sharv619/scrapper/pull/1/files)

The PR description reports a historical seven-test run and a browser walkthrough. GitHub's check rollup for PR #1 listed a successful GitGuardian check. The rollup does not verify the tests described in the PR body. The current Phase 1 tests are tracked separately on [PR #2](https://github.com/Sharv619/scrapper/pull/2).

The next product milestone in the Phase 2 PRD is to build the Australian public policy index from bundled snapshots, add an explicit refresh command, and keep the last good index on refresh failure. This receipt records GitHub metadata only. The existing builder still downloads HTML when run in lexical-only mode.

From the repository root, refresh the machine-readable receipt with `python -m tools.capture_pr 1`. The command uses the open-source [GitHub CLI](https://github.com/cli/cli), contacts GitHub when invoked, and writes `.launchpad/pr_receipts/pr-1.json` locally. The generated receipt is ignored by Git and separate from Launchpad's application audit trail.
