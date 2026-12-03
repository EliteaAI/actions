# AI code scan

A reusable AI review of an Elitea repo for **logical** vulnerabilities that CodeQL and Dependabot don't find: prompt injection, template injection, SSRF, sandbox escapes, secret leaks and other unsafe use of author input. Each repo calls the template, and findings go to **that repo's Security → Code scanning**, as `elitea-ai-scan / security`.

**Permission checks are off for now.** That covers authz, role escalation, ownership and IDOR. Their section in `CLAUDE.md` is commented out, and `scan.sh` drops any such finding. To turn them back on, uncomment the section, examples and severity line in `CLAUDE.md` and set `SCAN_PERMISSIONS=1`. They are then reported as a second tool, `elitea-ai-scan / permissions`. Rollout: `configurations` first (EliteaAI/configurations#123), then `elitea_core`, `elitea-sdk` and `EliteaUI`. Issue: EliteaAI/elitea_issues#7746.

| File | What it is |
|---|---|
| `CLAUDE.md` | Everything the model knows: the task, the checks, examples, "not a finding" rules, severity, and the verify pass. Commented-out parts (`<!-- -->`) are hidden from the model |
| `scan.sh` | Runs one scan. CI and local runs use the same script |
| `findings.schema.json` | Structured output |
| `to-sarif.jq` | `findings.json` → SARIF for Code scanning |
| `caller-example.yml` | The AI scan workflow to copy into each repo, as `.github/workflows/ai-code-scan.yml` |
| `trivy-caller-example.yml` | The dependency scan workflow (Trivy) to copy into each repo, as `.github/workflows/dependency-scan.yml` |
| `../.github/workflows/ai-code-scan.yml` | The reusable template (`workflow_call`) |

## Two modes

| | `prs` (weekly, default) | `full` (manual) | `full` with `full_via: batch` (optional) |
|---|---|---|---|
| Reviews | Non-bot PRs merged in the last N days (default 7) | All source under a path, as it is now, in groups of about `BATCH_KB` | Same groups |
| Runs on | `claude -p`, read-only tools; follows calls into other files | `claude -p` per group, same tools | [Message Batches API](https://platform.claude.com/docs/en/build-with-claude/batch-processing): single-shot, sees only its own files |
| Auth | Gateway, `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY` | Same | `ANTHROPIC_API_KEY` (`sk-ant-api...`) only: gateways and subscription tokens get 401 |
| Takes | Minutes | Minutes per group | Usually under 1 h, at most 24 h |
| Cost seen | 7 days: `indexer_worker` $0.12, `configurations` $0.19 | `elitea_core/api/v2` $2.50; one file (`inject.py`) $0.06 | About half of `full`; not measured yet |

## Add a repo

Each scanned repo has a small caller workflow that reuses the template in this repo, `../.github/workflows/ai-code-scan.yml`. Alerts go to that repo's own Security → Code scanning, so the paths exist there and GitHub shows the code.

1. Copy `caller-example.yml` to `.github/workflows/ai-code-scan.yml` in the repo. It runs Monday 03:00 UTC, plus manual runs.
   - Also copy `trivy-caller-example.yml` to `.github/workflows/dependency-scan.yml`. It runs Trivy (`trivy-fs.yml`) on dependency CVEs, on push to `main` and Monday 03:30 UTC, and reports to the same Code scanning under the `trivy-deps` category. It needs no secrets.
2. In the repo's Settings → Secrets and variables → Actions, add the auth secrets. Better, add them once as **organization** secrets and give the repos access.
   - **Gateway (default for Elitea):**
     - `ANTHROPIC_BASE_URL`: the gateway URL. Keep it a secret: the workflows are public.
     - `ANTHROPIC_AUTH_TOKEN`: the gateway token.
     - This covers `prs` and `full`.
   - Alternatives: `CLAUDE_CODE_OAUTH_TOKEN` (from `claude setup-token`) or `ANTHROPIC_API_KEY`.
   - Only for the optional `full_via: batch`: `ANTHROPIC_API_KEY`, an Anthropic API key starting with `sk-ant-api`. A gateway token gets **401** there.
   - The caller passes them with `secrets: inherit`. Nothing else is needed: the run's own `GITHUB_TOKEN` reads the PRs and uploads the SARIF.
3. Variables are optional, on the repo or the org:

   | Variable | Default | Meaning |
   |---|---|---|
   | `CLAUDE_MODEL` | `sonnet` | Model or alias. The `sonnet` alias works through the gateway, which maps it to its own model id; `full_via: batch` maps it to `claude-sonnet-5-5` |
   | `SARIF_MIN_SEVERITY` | `high` | Lowest severity sent to Code scanning: `critical`, `high`, `medium` or `low` |
4. Code scanning must be on in the repo. It is when CodeQL default setup is enabled, as in the Elitea repos.
5. First run: the repo's Actions → **AI code scan** → Run workflow, with `mode` = `prs` and `arg` = `7`.
   - For a small `full` test, set `mode` = `full` and `arg` = a single file.
   - With `full_via: batch`, if the run stops waiting, the summary shows a `msgbatch_...` id. Run again with `batch_id` set to it.

The schedule runs only from the default branch. GitHub disables schedules in public repos after 60 days without activity: re-enable them under Actions → AI code scan.

The template's inputs are `mode`, `arg`, `batch_id`, `model`, `min_severity` and `actions_ref`, all optional. It runs on `ubuntu-latest` with `contents: read`, `pull-requests: read` and `security-events: write`, and only one scan per repo runs at a time.

## Reading the alerts

In the scanned repo, go to Security → Code scanning and filter **Tool** by `elitea-ai-scan / security`: prompt injection, injection, SSRF, secrets, SSTI and the rest. With permission checks on, `elitea-ai-scan / permissions` also appears, for authz, privilege escalation and IDOR.

- **Severity:** critical, high, medium or low, from the model. It sorts and filters like CodeQL's.
- **The alert text:** the title, the PR (`prs` mode), why it's an issue, how it's reachable, what was verified, and the fix. The analysis is tied to the scanned commit, so the location points at the right lines.
- **Who can see alerts:** GitHub lists code scanning alerts only for users with write access or higher. Logs and the job summary show counts only.
- **Categories:**
  - `full` scans use `ai-scan/<repo>/full`. A later `full` scan updates the same alerts and closes the ones it no longer finds.
  - Weekly scans use `ai-scan/<repo>/prs/<date>`, so next week's scan, which covers other PRs, doesn't close them. Close those by dismissing the alert, or by fixing the code and re-running `full`.
- **Dedup:** an alert's identity is repo + file + category + function, not the line, so the same issue found again updates its alert.

## Run locally

Uses whatever Claude Code uses on your machine: the gateway env, your login, `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_API_KEY`.

```bash
security-scan/scan.sh EliteaAI/elitea_core                       # prs, last 7 days
security-scan/scan.sh EliteaAI/EliteaUI prs 14
security-scan/scan.sh EliteaAI/elitea_core full api/v2/inject.py # full, one file (about $0.06)
DRY_RUN=1 security-scan/scan.sh EliteaAI/elitea_core full api/v2  # count files and calls, no model call

# Optional: full mode through the Batches API (needs an Anthropic API key)
export ANTHROPIC_API_KEY=sk-ant-api...
FULL_VIA=batch security-scan/scan.sh EliteaAI/elitea_core full api/v2/inject.py
FULL_VIA=batch MAX_REQUESTS=2 security-scan/scan.sh EliteaAI/elitea_core full api/v2
FULL_VIA=batch BATCH_ID=msgbatch_... security-scan/scan.sh EliteaAI/elitea_core full api/v2   # collect later
```

- **Output:** `security-scan/.out/<repo>/`, which is gitignored.
  - `findings.json`: every finding.
  - `results.sarif`: what CI would upload.
  - `prs.md` / `requests.jsonl`: what the model got.
  - `result-*.json`: the raw results.
- **Uploads:** a local run never uploads unless you set `SARIF_UPLOAD_REPO`. To see what CI would upload, set `SARIF_PATH_PREFIX=""`: paths are then repo-relative, as in CI.
- **Settings:**
  - `CLAUDE_MODEL`;
  - `BATCH_KB`, the size of one batch request (default 150);
  - `SARIF_MIN_SEVERITY`.
- **Needs:** `git`, `jq`, `curl`; for `prs` also `claude` and `gh`.

The findings are vulnerability locations in public repos. Don't paste them into issues, PRs or chats.

## How it works

1. `scan.sh` shallow-clones the target repo's default branch.
2. **`prs` mode:**
   - It writes every non-bot merged PR in the window (number, title, description, `gh pr diff`) into `prs.md`.
   - It runs `claude -p` from this directory, so `CLAUDE.md` is loaded as project memory, with these flags:
     - `--add-dir <target> --add-dir <out>`;
     - `--tools Read,Grep,Glob --permission-mode dontAsk`: read-only, nothing else allowed;
     - `--setting-sources project --strict-mcp-config`: the target repo's `CLAUDE.md`, hooks and MCP servers aren't loaded;
     - `--json-schema findings.schema.json`.
3. **`full` mode:** it lists the source files (skipping tests, migrations, static and minified files) and splits them into groups of about `BATCH_KB`.
   - **Default:** one `claude -p` call per group, with the same flags as `prs`. It has to read every listed file and may open others to follow a call.
   - **`full_via: batch` / `FULL_VIA=batch`:** each group goes into one Message Batches request, files inlined with line numbers. `CLAUDE.md` is the cached system prompt and the schema is structured output. It submits one batch, polls every minute, and collects the results.
4. **Verify pass:** the model verifies its own candidates and reports only confidence 7/10 or higher. The method and false-positive rules are adapted from [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) (MIT), except its rule that "user content in an AI prompt is not a vulnerability".
5. **Output:** it merges the results, prints counts, builds SARIF, and uploads it when `SARIF_UPLOAD_REPO` is set. A failed or partial scan exits non-zero and uploads nothing.

## Tuning

Edit `CLAUDE.md`, run one repo locally, and compare `findings.json` before and after. When a real finding or a recurring false positive shows a pattern that isn't covered, add an example or a "Not a finding" line.
