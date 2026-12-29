#!/usr/bin/env bash
# Apply main branch protection for Dirgha-AI/oversight-bench.
#
# Requires a token with admin rights on the repository. GitHub rejects branch
# protection on private repositories on the Free plan ("Upgrade to GitHub Pro
# or make this repository public"); re-run this script once the repository is
# public or on a paid plan.
set -euo pipefail
REPO="${REPO:-Dirgha-AI/oversight-bench}"
BRANCH="${BRANCH:-main}"
gh api -X PUT "repos/${REPO}/branches/${BRANCH}/protection" \
  -H "Accept: application/vnd.github+json" \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["20-task PR smoke (Arm C, offline)"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false,
    "require_last_push_approval": false
  },
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "block_creations": false,
  "required_conversation_resolution": true
}
JSON
gh api "repos/${REPO}/branches/${BRANCH}/protection" >/dev/null && echo "branch protection applied on ${REPO}:${BRANCH}"
