# Public vulnerability registry

One JSON file per entry, named `<id>.json` (for example `DVSL-2026-0001.json`),
validated against [`schemas/vuln-entry.schema.json`](../schemas/vuln-entry.schema.json)
by `scripts/validate_vulns.py` in CI.

## What may be recorded here

This repository is **public**. An entry may be added only when **all** of these hold:

1. The affected system is our own project or we hold written permission to test it
   (`authorization`).
2. The issue is resolved or already public: `status` is one of `fixed`, `mitigated`,
   `accepted-risk`, `disclosed`, or `not-affected`. There is deliberately no `open`
   or `triaged` status.
3. Any affected third-party maintainer has agreed to publication.
4. `summary` describes impact and remediation only: no exploit steps, payloads,
   secrets, personal data, or internal hostnames.

Unresolved findings stay in a private channel: GitHub private vulnerability
reporting / draft security advisories, or a separate private repository.

## Lifecycle

```text
private intake (advisory / private repo)
  -> triage and fix (private)
  -> coordinated disclosure decision
  -> PR adding vulns/<id>.json   (CI: validate_vulns.py)
  -> merge = publication
```

## IDs

`DVSL-YYYY-NNNN`, where `YYYY` is the year the entry is published and `NNNN` is a
sequential number within that year. Add CVE or GHSA identifiers to `aliases`.

## Validate locally

```bash
python3 scripts/validate_vulns.py
python3 -m unittest discover -s tests -v
```

Expected: `VULN_REGISTRY=PASS` and `OK`.

## Field reference

| Field | Required | Notes |
| --- | --- | --- |
| `schema_version` | yes | `"1.0"` |
| `id` | yes | Must equal the filename stem |
| `title`, `summary` | yes | No exploit details |
| `status` | yes | `fixed` also requires `fixed_in` and `dates.fixed` |
| `severity` | yes | `critical` / `high` / `medium` / `low` / `info` |
| `authorization` | yes | `own-project` / `written-permission` |
| `affected[]` | yes | `project`, `versions` (free-form range), optional `component` |
| `dates` | yes | `reported`, `published`, optional `fixed`; ISO dates, not in the future, not before `reported` |
| `cvss` | no | `version` `3.1` or `4.0` and a matching `vector` |
| `cwe`, `aliases`, `fixed_in`, `references` | no | `references` must be `https://` URLs |
