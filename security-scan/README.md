# AI code scan

A reusable AI review of an Elitea repo for **logical** vulnerabilities that CodeQL and Dependabot don't find: prompt injection, template injection, SSRF, sandbox escapes, secret leaks and other unsafe use of author input. Each repo calls the template, and findings go to **that repo's Security → Code scanning** as `elitea-ai-scan / security`. Rollout: `configurations` first (EliteaAI/configurations#123), then `elitea_core`, `elitea-sdk` and `EliteaUI`. Issue: EliteaAI/elitea_issues#7746.

**Permission checks are off for now.** That covers authz, role escalation, ownership and IDOR. Their section in `CLAUDE.md` is commented out, and `scan.sh` drops any such finding. To turn them back on, uncomment the section, examples and severity line in `CLAUDE.md` and set `SCAN_PERMISSIONS=1`. They are then reported as a second tool, `elitea-ai-scan / permissions`.

| File | What it is |
|---|---|
| `../.github/workflows/ai-code-scan.yml` | The reusable template (`workflow_call`). **Its inputs and secrets, with defaults and descriptions, are the reference.** |
| `caller-example.yml` | The AI scan caller to copy into a repo |
| `trivy-caller-example.yml` | The dependency scan (Trivy, `trivy-fs.yml`) caller to copy into a repo |
| `scan.sh` | Runs one scan with `claude -p`. CI and local runs use the same script |
| `CLAUDE.md` | Everything the model knows: the task, the checks, examples, "not a finding" rules, severity, and the verify pass. Commented-out parts (`<!-- -->`) are hidden from the model |
| `findings.schema.json` | Structured output |
| `to-sarif.jq` | `findings.json` → SARIF for Code scanning |

## Modes

- **`prs` (weekly, the default):** reviews the non-bot PRs merged into `main` in the last N days (default 7).
  - The agent follows calls into unchanged code to judge a change's impact.
  - Lockfiles and generated files are left out of the diffs.
  - A PR whose diff is too large (`MAX_PR_DIFF_KB`, default 200) or can't be fetched is skipped and counted, not fatal. All diffs together are capped at `MAX_PRS_KB` (default 1500).
- **`full` (manual):** reviews all source under a path as it is now.
  - Files are split into groups of about `GROUP_KB` (default 150), one `claude -p` call each, `FULL_PARALLEL` (default 3) at a time.
  - Each call has to read every listed file and may open others.
  - Each `full` path has its own Code scanning category, so a narrow scan (one file) never closes the alerts of a broader one (`api/v2`, `.`).
- **Spend:**
  - Each call is capped by `--max-budget-usd` (`MAX_BUDGET_USD`, default 5).
  - A `full` scan stops starting new calls once `MAX_RUN_USD` (input `max_run_usd`, default 25) is spent.
  - Hitting a cap fails the run and uploads nothing.
  - Costs seen:

    | Scan | Cost |
    |---|---|
    | `prs`, 7 days, `indexer_worker` | $0.12 |
    | `prs`, 7 days, `configurations` | $0.19 |
    | `full`, one file | $0.03–0.09 |
    | `full`, `elitea_core/api/v2` | $2.50 |
- **Not a pre-merge gate:** `prs` mode sees code only after it's merged, so an issue can sit on `main` for up to a week before the scan reports it. That trades latency for cost and for a single private channel (Code scanning). A PR-time check, like anthropics/claude-code-security-review, would catch it before merge, but would comment on public PRs.

## Add a repo

1. Copy `caller-example.yml` to `.github/workflows/ai-code-scan.yml`.
   - It calls the template with `@main`, so every repo always runs the latest template and scanner code. Nothing to update when they change.
   - The template checks the scanner code out at the same commit as the template itself (`job.workflow_sha`), so the two always match.
   - **Trade-off:** anyone who can push to `EliteaAI/actions` `main` changes what runs in every repo, with the stage key passed in. Keep branch protection and review on `main`.
   - To freeze one repo on a tested version, replace `main` with a full commit SHA. Dependabot's `github-actions` updates then propose new SHAs.
2. Copy `trivy-caller-example.yml` to `.github/workflows/dependency-scan.yml`. It runs once a week (Monday 03:30 UTC) and on manual runs, not on every push. It needs no secrets.
3. Add two secrets to the repo (Settings → Secrets and variables → Actions), or once as **organization** secrets with access for the repo:
   - `ELITEA_API_KEY_STAGE`: the LiteLLM key for stage. Claude Code sends it as `Authorization: Bearer`.
   - `DEPLOYMENT_URL_STAGE`: the stage deployment URL, for example `https://<host>/`. The template points Claude Code at `<DEPLOYMENT_URL_STAGE>/llm`, and Claude Code adds `/v1/messages`.
     - `/llm` is a public route on the platform, so a LiteLLM key goes straight through to LiteLLM.
     - An Elitea user token would also work: the platform then swaps it for the project's LiteLLM key.
     - Keep the URL a secret, because the workflows are public.
   - Both are required: the run fails right away without them.
   - The caller passes only these two secrets, not `secrets: inherit`.
   - The run's own `GITHUB_TOKEN` reads the PRs and uploads the SARIF. It is not passed to the model.
4. Optional variables:
   - `CLAUDE_MODEL`: default `claude-sonnet-5-5`. With a raw LiteLLM key the name goes to LiteLLM unchanged, so it must be a model name that key may use. Project models are named `<project_id>_<model>` on the platform's LiteLLM, for example `1_claude-sonnet-5-5`. The key's allowed list shows them.
   - `SARIF_MIN_SEVERITY`: default `high`.
5. Code scanning must be on in the repo. It is when CodeQL default setup is enabled.
6. First run: the repo's Actions → **AI code scan** → Run workflow, with `mode` = `prs` and `arg` = `7`.

The schedule runs only from the default branch. GitHub disables schedules in public repos after 60 days without activity: re-enable them under Actions → AI code scan.

**Caching:**
- AI scan: the npm cache for Claude Code, keyed on the pinned `CLAUDE_CODE_VERSION`.
- Trivy: the binary (`setup-trivy` `cache: true`, pinned version) and the vulnerability DB (`actions/cache`, one key per day; Trivy refreshes a DB older than a day itself).
- The scanned repo is checked out fresh each run. The scans install no project dependencies: they read code and manifests only.

**Security notes:**
- The template runs with `contents: read`, `pull-requests: read` and `security-events: write`.
- The model gets Read, Grep and Glob only: no shell, no network tools, and no GitHub token.
- The model still holds the LLM credential (the Elitea stage key) while it reads PR text that an attacker could have written. The read-only tools are what limit the damage. Use a key for a project with a spend limit.
- Only one scan per repo and mode runs at a time. Queued runs wait instead of being dropped.

## Reading the alerts

In the scanned repo, go to Security → Code scanning and filter **Tool** by `elitea-ai-scan / security`.

- **Severity:** critical, high, medium or low, from the model.
- **The alert text:** the title, the PR (`prs` mode), why it's an issue, how it's reachable, what was verified, and the fix. The analysis is tied to the scanned commit, so the location shows the code.
- **Who can see alerts:** only users with write access. Logs and the job summary show counts only.
- **Categories:**
  - `ai-scan/<repo>/full/<path hash>`: a later `full` scan of the same path updates its alerts and closes the ones it no longer finds.
  - `ai-scan/<repo>/prs/<date>`: one per weekly run, so the next week's scan, which covers other PRs, doesn't close them. Dismiss them, or fix the code and run `full` on that path.
- **Dedup:** an alert's identity is repo + file + category + function name (last part, case-insensitive) + a 50-line bucket.
  - The same issue found again updates its alert, even if the model writes `Class.method` one time and `method` the next.
  - Two issues far apart in one long function stay separate alerts.
  - The category is still the model's choice: the same issue reported once as `ssrf` and once as `other` opens two alerts.

## Run locally

Uses whatever Claude Code uses on your machine. To match CI, point it at the stage proxy, then run as below. `gh` must be logged in.

```bash
export ANTHROPIC_BASE_URL="$DEPLOYMENT_URL_STAGE/llm" ANTHROPIC_AUTH_TOKEN="$ELITEA_API_KEY_STAGE" CLAUDE_MODEL=claude-sonnet-5-5
```

```bash
security-scan/scan.sh EliteaAI/elitea_core                        # prs, last 7 days
security-scan/scan.sh EliteaAI/EliteaUI prs 14
security-scan/scan.sh EliteaAI/elitea_core full api/v2/inject.py  # full, one file
DRY_RUN=1 security-scan/scan.sh EliteaAI/elitea_core full api/v2   # count files and calls only
TARGET_DIR=../elitea_core security-scan/scan.sh EliteaAI/elitea_core full api/v2   # use an existing checkout
```

- **Output:** `security-scan/.out/<repo>/`, which is gitignored.
  - `findings.json`: every finding.
  - `results.sarif`: what CI would upload. Set `SARIF_PATH_PREFIX=""` for CI's repo-relative paths.
  - `prs.md`: the PRs the model got.
  - `result-*.json`: the raw `claude` results.
- **Uploads:** a local run never uploads unless you set `SARIF_UPLOAD_REPO`.

The findings are vulnerability locations in public repos. Don't paste them into issues, PRs or chats.

## How it works

1. **Code:** it uses the caller's checkout (`TARGET_DIR`), or clones the repo with your `gh` credentials when run locally.
2. **`prs`:** it writes the non-bot PRs merged in the window into `prs.md`: number, title, description (first 2,000 characters) and diff, within the caps above.
3. **`full`:** it lists the source files, skipping tests, migrations, static and minified files, and groups them.
4. **The model call:** `claude -p` runs from this directory, so `CLAUDE.md` is its project memory, with these flags:
   - `--add-dir <target> --add-dir <out>`;
   - `--tools Read,Grep,Glob --permission-mode dontAsk`;
   - `--setting-sources project --strict-mcp-config`: the target repo's `CLAUDE.md`, hooks and MCP servers aren't loaded;
   - `--max-turns` and `--max-budget-usd`;
   - `--json-schema findings.schema.json`.
5. **Verify pass:** the model verifies its own candidates and reports only confidence 7/10 or higher. The method and the false-positive rules are adapted from [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) (MIT).
6. **Output:** it merges the results, prints counts, builds SARIF and uploads it. A failed or partial scan, or a hit cap, exits non-zero and uploads nothing.

## Tuning

Edit `CLAUDE.md`, run one repo or path locally, and compare `findings.json` before and after. When a real finding or a recurring false positive shows a pattern that isn't covered, add an example or a "Not a finding" line.
