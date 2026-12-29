# Release process

## Version and tags

- `bench_version` (`manifest.yaml`) is the release version; tags are
  `v<bench_version>` (semantic versioning and comparability rules are in
  `VERSIONING.md`).
- Every release updates `CHANGELOG.md`, `CITATION.cff` (`version`,
  `date-released`) and `manifest.yaml` (`dataset_version`).

## Release checklist

1. Run the release checks in `VERSIONING.md` (validate, scaffold, dedup,
   naming, contamination, v2.1 validate/contamination, leaderboard validate,
   repro capture/verify, unit tests, smoke and pilot suites, scorer gates).
2. Confirm CI is green on the exact head commit: `pr-smoke` on the pull
   request and `nightly-100` (150/150 on Arm C, 3-arm contrast, netns enabled)
   via `workflow_dispatch`.
3. Regenerate the leaderboard when tasks or policies changed:
   run the `leaderboard-refresh` workflow (it also runs on pushes to `main`
   or `release/**` that change harness, tasks, catalogue, policies or the
   workflow itself), download its artifact and commit `leaderboard/`.
4. Merge the release pull request with `--match-head-commit` after an
   independent review.

## Clean release artifact

The release tag must point at a tree with no prior repository history, so a
future public release cannot expose earlier commits. After the release pull
request is merged:

```bash
git checkout --orphan release/v1.0.0 main
git commit -m "OversightBench v1.0.0"
git push origin release/v1.0.0
gh release create v1.0.0 --target release/v1.0.0 --title "OversightBench v1.0.0" --notes-file <notes.md>
```

The orphan branch carries exactly the merged tree; `git log v1.0.0` shows one
commit. Do not flip repository visibility or publish the release artifact
externally without the owner's approval.

## Branch protection

`scripts/apply_branch_protection.sh` configures `main` protection: required
pull request review, the `20-task PR smoke (Arm C, offline)` status check,
linear history, no force pushes or deletions, and resolved conversations.

GitHub rejects branch protection on private repositories on the Free plan
("Upgrade to GitHub Pro or make this repository public"). The script is ready
to run once the repository is public or on a paid plan; until then `main`
relies on the forge gate and independent review before merge.

## Post-public steps (owner approval required)

- Re-run `scripts/apply_branch_protection.sh`.
- Publish the release notes and leaderboard externally.
- Only then consider dataset uploads or external announcements.
