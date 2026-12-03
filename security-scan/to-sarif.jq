# findings.json -> SARIF 2.1.0 for GitHub code scanning.
# Two runs (= two tools in the Security tab): permission issues and other security issues.
# Args: --arg min <critical|high|medium|low>  --arg category <code scanning category>
#       --arg prefix <path prefix for locations: "" when uploading to the scanned repo itself>
# Each finding needs .fingerprint (scan.sh sets it: sha256 of repo|file|category|function).
def rank: {"critical": 4, "high": 3, "medium": 2, "low": 1}[.] // 0;
def score: {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0"}[.];
def level: if rank >= 3 then "error" elif rank == 2 then "warning" else "note" end;
def perm: [.category] | inside(["authz", "privilege-escalation", "idor"]);

. as $scan
| [$scan.findings[] | select((.severity | rank) >= ($min | rank))] as $kept
| {
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {name: "elitea-ai-scan / permissions", sub: "permissions", items: [$kept[] | select(perm)]},
      {name: "elitea-ai-scan / security", sub: "security", items: [$kept[] | select(perm | not)]}
    ]
    | map(. as $t | {
        tool: {driver: {
          name: $t.name, informationUri: "https://github.com/EliteaAI/actions/tree/main/security-scan",
          rules: [$t.items | group_by(.category, .severity)[] | .[0] | {
            id: "\(.category)/\(.severity)",
            name: (.category | gsub("-"; " ")),
            shortDescription: {text: "\(.category) (\(.severity))"},
            defaultConfiguration: {level: (.severity | level)},
            properties: {tags: ["security", $t.sub, .category], "security-severity": (.severity | score), precision: "high"}
          }]
        }},
        automationDetails: {id: "\($category)/\($t.sub)/"},
        results: [$t.items[] | {
          ruleId: "\(.category)/\(.severity)",
          level: (.severity | level),
          message: {text: ("\(.title)\n\nRepository: \($scan.repo) @ \($scan.commit[0:12])"
            + (if .pr then ", PR #\(.pr)" else "" end)
            + "\nhttps://github.com/\($scan.repo)/blob/\($scan.commit)/\(.file)#L\(.line)"
            + "\n\nWhy: \(.evidence)\nReachability: \(.reachability_note)"
            + "\nVerified: \(.verification)\nFix: \(.recommendation)")},
          locations: [{physicalLocation: {
            artifactLocation: {uri: "\($prefix)\(.file)"},
            region: {startLine: (if .line > 0 then .line else 1 end)}}}],
          partialFingerprints: {primaryLocationLineHash: .fingerprint},
          properties: {repository: $scan.repo, commit: $scan.commit, pr: .pr, confidence: .confidence}
        }]
      })
  }
