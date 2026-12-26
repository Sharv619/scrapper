# Launchpad v1 release readiness

Phase 1 merged as [PR #2](https://github.com/Sharv619/scrapper/pull/2). Its browser and CI evidence is linked there. Phase 2 starts from merge commit `1307c8c`. The backend baseline was 33 passing tests.

## Release scope

Launchpad v1 is a single-operator application for a laptop or homelab host. The phone browser is the reference client. It connects over the operator's HTTPS origin, runs local prompt checks and policy search, and can upload, preview, audit, and delete files. External synthesis is disabled by default. The private archive is an optional read-only feature for operators who already have a local `sharvilak_writes` Chroma index.

## Release checklist

- [ ] Review and merge the Phase 2 PR and confirm its CI checks.
- [x] A fresh runtime virtual environment installed `requirements.txt`, built the local corpus from 16 snapshots (470 passages), and answered a known policy question with passage references. The network-denied builder test and phone viewport acceptance flow also passed.
- [ ] On a physical phone using the operator's HTTPS endpoint, connect, check a prompt, upload a synthetic PNG, view/download its preview, inspect audit history, delete the file, and disconnect. The automated phone viewport walkthrough verifies application behavior, while this step verifies the end user's transport and device.
- [ ] Verify the native Flutter client on a phone or emulator if advertising native support. Its CI test covers the shell.
- [ ] Confirm the code license and source rights before publishing. The repository has no text `LICENSE` grant. Public availability of the corpus is separate from permission to redistribute it. Review the [source manifest](../policy_sources/sources.json) and original publisher terms. The TPDi snapshot states CC BY-NC-ND 4.0. DTA snapshots include CC BY 4.0 notices with exceptions. Confirm what may be included in a release, record the required attribution, and remove or replace sources that lack the necessary permissions. Do not assign a license to third-party material or publish an archive export.
- [ ] Tag the reviewed release commit and publish release notes with supported formats, local data paths, setup instructions, and limitations.

Private Archive uses lexical retrieval over an optional local export. The separately maintained archive's vector retrieval and Ollama generation are not integrated into Launchpad. External synthesis remains an optional operator action for public-policy mode and requires a durable attempt record before dispatch. That record describes a possible transfer and does not claim geographic storage guarantees.

## Repeat the browser walkthrough

Install Playwright in a development environment and install Chromium, or pass an existing system executable. The script starts its own loopback host with temporary storage and synthetic credentials and archive data.

```bash
python -m pip install playwright
python -m playwright install chromium
python -m tools.phase2_browser_smoke --output /tmp/launchpad-browser-evidence
```

The output contains a synthetic trace and screenshots for review. No real provider or archive is needed.
