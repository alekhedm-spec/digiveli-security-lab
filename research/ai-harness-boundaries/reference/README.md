# Generic boundary reference kit

`boundary_kit.py` is a dependency-free reference for five defensive controls
from the [research plan](../PLAN.md). Synthetic regression tests live in
[`tests/test_boundary_kit.py`](../../../tests/test_boundary_kit.py) and run in the
`security-baseline` CI job.

| Hypothesis | Control | What the synthetic test proves |
| --- | --- | --- |
| AH-002 | `resolve_within` | Traversal, absolute paths, NUL bytes and symlinks that leave the workspace are refused. |
| AH-003 | `run_contained` | A `setsid` + double-fork grandchild does not survive a bounded run (Linux `PR_SET_CHILD_SUBREAPER`); a child that predates the run is not touched. |
| AH-004 | `find_credentials` | Twelve credential shapes are detected by name, never echoed; ordinary URLs, emails and test-mode keys are not flagged; the repository has no credential-shaped literals. |
| AH-005 | `EvidenceManifest` | Added, removed, modified (also same-size) and symlinked evidence is detected after capture. |
| AH-006 | `review_job_isolation` | A rendered Kubernetes Job is non-root, credential-free and selected by a default-deny NetworkPolicy; any egress allowance is a single address with explicit ports. |

## Method

1. Write the test against the weak behaviour first and record that it fails.
2. Add the control and keep the test as a regression gate.
3. Mutate the control (for example, disable orphan adoption) and confirm the
   test fails again, so the test measures the control rather than the fixture.

## Limits

- Reference code, not a sandbox. A strong boundary is still an OS one:
  containers, separate UIDs, cgroups and network namespaces.
- `run_contained` assumes one bounded run per controller process and Linux.
- Credential patterns are a secondary control behind path-based exclusion of
  credential files; new token formats appear over time.
- `review_job_isolation` checks a rendered manifest statically. A NetworkPolicy
  only takes effect when the cluster's CNI enforces it; verify that separately.
- Canary credentials in the tests are assembled at run time and are fake.
