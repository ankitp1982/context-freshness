# Context freshness

A deterministic resolver for competing knowledge records. Explicit authority, scope, effective date, expiry, revocation, and source revision determine which records can inform a decision. Equally authoritative contradictions remain conflicts until a source explicitly supersedes an older record.

```sh
python3 -m unittest -v
python3 resolve.py example.json
```

The example selects the ADR's billing ownership and displays the conflicting chat message. Supply grants and pinned revisions from the caller's authenticated context. A policy can list `known_grants`. The report includes the policy digest and the effective query time. Citations for repository records include both repository and revision.

## Inspect the disagreement

Run `python3 run_experiment.py` to resolve the supplied example, then set both records to equal authority. The second result is a conflict with no selected value. An explicit supersedes relationship takes effect when the successor has the same authority and scope and is effective later. Revocation lets the earlier record be considered again if it still qualifies.

Use `recorded_at` for backdated corrections. An as-of query considers a correction only from the time it was recorded, even when its effective date is earlier.
