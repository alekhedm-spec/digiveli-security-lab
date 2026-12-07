# GitHub repository settings checklist

These settings live outside version control and must be applied by a
repository administrator. Record the date and who applied each one.
Menu names may vary as GitHub changes its UI.

| # | Setting | Where | Recommended value | Applied (date / by) |
| --- | --- | --- | --- | --- |
| 1 | Private vulnerability reporting | Settings → Advanced Security | Enabled | |
| 2 | Dependabot alerts | Settings → Advanced Security | Enabled | |
| 3 | Dependabot security updates | Settings → Advanced Security | Enabled | |
| 4 | Secret scanning + push protection | Settings → Advanced Security | Enabled (free for public repos) | |
| 5 | Code scanning (CodeQL default setup) | Settings → Advanced Security | Enabled once source code (Python) exists | |
| 6 | Default branch ruleset for `main` | Settings → Rules → Rulesets | Require PR; require status check `security-baseline`; block force pushes and deletions; require linear history | |
| 7 | Code owner review | Same ruleset | Enable when a second maintainer exists; a sole owner cannot approve their own PR | |
| 8 | Actions permissions | Settings → Actions → General | Workflow permissions: read-only; do not allow Actions to create or approve PRs | |
| 9 | Allowed actions | Settings → Actions → General | Allow GitHub-owned actions and explicitly listed actions only | |
| 10 | Fork PR workflows | Settings → Actions → General | Require approval for first-time contributors (or all outside collaborators) | |

## Verification

After applying, verify from the API (read-only):

```bash
gh api repos/alekhedm-spec/digiveli-security-lab --jq '.security_and_analysis'
gh api repos/alekhedm-spec/digiveli-security-lab/private-vulnerability-reporting
gh api repos/alekhedm-spec/digiveli-security-lab/rulesets
gh api repos/alekhedm-spec/digiveli-security-lab/actions/permissions/workflow
```

Expected: secret scanning and push protection `enabled`, private
vulnerability reporting `{"enabled": true}`, one active ruleset targeting
`main`, and `default_workflow_permissions` equal to `read`.
