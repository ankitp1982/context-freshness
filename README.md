# Context freshness

A deterministic resolver for competing knowledge records. Explicit authority, scope, effective date, expiry, revocation, and source revision determine which records can inform a decision. Equally authoritative contradictions remain conflicts until a source explicitly supersedes an older record.

Requires Python 3.10 or later.

```sh
python3 -m unittest -v
python3 resolve.py example.json
```

The example selects the billing owner named in the ADR and reports a conflicting chat message. Supply records, grants and revision pins from your authenticated source. The access-filtering test checks that excluded records leave neither their contents nor their identifiers in the result.

## Inspect the disagreement

Run `python3 run_experiment.py` to resolve the supplied example and then change the two records to equal authority. The result switches from a selected record with dissenting evidence to a conflict with no selected value. A later date does not imply an override. To replace a record, supply an explicit supersedes relationship from a later record with the same authority and scope. A revoked successor is excluded before supersession is evaluated; historical resurrection policy may need stronger domain-specific rules.

Set authority order in the caller policy. Keep the source citation beside the selected value so a reviewer can inspect what the policy chose.
