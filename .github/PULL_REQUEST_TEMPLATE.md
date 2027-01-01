## Problem and change

Link the issue and explain what changes for a user. Keep vulnerabilities private.

## Safety and failure modes

Describe affected data, privileges, denied paths, stale plans and recovery. For display-only changes, explain what remains read-only.

## Evidence

- [ ] Reviewed [the boundaries](../BOUNDARIES.md) and kept the default host read-only.
- [ ] Added regression coverage or explained why the change needs none.
- [ ] Listed checks run and any skipped checks from [the contributor guide](../CONTRIBUTING.md).
- [ ] Used synthetic data and redacted logs or screenshots. No native write tests ran locally.

Include before and after screenshots for visible changes and note any new dependencies or notices.
