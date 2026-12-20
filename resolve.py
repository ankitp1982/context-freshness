"""Resolve dated knowledge records without treating recency as authority."""

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path


def instant(text: str) -> dt.datetime:
    parsed = dt.datetime.fromisoformat(text)
    if parsed.utcoffset() is None:
        raise ValueError("timestamps must include an offset")
    return parsed


def grants(value: object) -> set[str] | None:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        return None
    return set(value)


def pinned(record: dict, revisions: dict) -> bool:
    if "repo" not in record and "revision" not in record:
        return True
    repo, revision = record.get("repo"), record.get("revision")
    return (
        isinstance(repo, str)
        and bool(repo.strip())
        and isinstance(revision, str)
        and bool(revision.strip())
        and revisions.get(repo) == revision
    )


def citation(record: dict) -> dict:
    fields = (
        "id",
        "value",
        "source",
        "authority",
        "scope",
        "effective_at",
        "repo",
        "revision",
        "recorded_at",
    )
    return {field: record[field] for field in fields if field in record}


def resolve(records: list[dict], query: dict, policy: dict) -> dict:
    now = instant(query["at"])
    ranks = policy["authority_rank"]
    permitted = grants(query.get("grants"))
    known = grants(policy["known_grants"]) if "known_grants" in policy else permitted
    if permitted is None or known is None or not permitted.issubset(known):
        raise ValueError("invalid query or policy grants")
    revisions = query["revisions"]
    if not isinstance(revisions, dict):
        raise TypeError("revisions must map repository IDs to pinned revisions")
    policy_digest = hashlib.sha256(
        json.dumps(policy, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()
    result_metadata = {"as_of": now.isoformat(), "policy_sha256": policy_digest}
    applicable, rejected = [], []
    ids = set()
    for record in records:
        # Never disclose inaccessible record IDs, contents or existence in the result.
        required = grants(record.get("requires"))
        if required is None or not required.issubset(permitted):
            continue
        if record["key"] != query["key"] or record["scope"] not in {
            query["scope"],
            "global",
        }:
            continue
        if "recorded_at" in record and instant(record["recorded_at"]) > now:
            continue
        if record["id"] in ids:
            raise ValueError("duplicate accessible record ID")
        ids.add(record["id"])
        reason = None
        if instant(record["effective_at"]) > now:
            reason = "not effective"
        elif record.get("revoked_at") and instant(record["revoked_at"]) <= now:
            reason = "revoked"
        elif record.get("expires_at") and instant(record["expires_at"]) <= now:
            reason = "expired"
        elif record["authority"] not in ranks:
            reason = "unknown authority"
        elif not pinned(record, revisions):
            reason = "stale or unknown revision"
        if reason:
            rejected.append({"id": record["id"], "reason": reason})
        else:
            applicable.append(record)
    if not applicable:
        return {
            **result_metadata,
            "status": "unknown",
            "selected": [],
            "conflicts": [],
            "rejected": rejected,
        }
    # Supersession is explicit and permitted only within equal scope and authority.
    by_id = {r["id"]: r for r in applicable}
    superseded = set()
    for record in applicable:
        for old_id in record.get("supersedes", []):
            old = by_id.get(old_id)
            if (
                old
                and old["authority"] == record["authority"]
                and old["scope"] == record["scope"]
                and instant(old["effective_at"]) < instant(record["effective_at"])
            ):
                superseded.add(old_id)
    current = [r for r in applicable if r["id"] not in superseded]

    def order(record: dict) -> tuple[int, int]:
        return ranks[record["authority"]], int(record["scope"] == query["scope"])

    best = max(map(order, current))
    leaders = [r for r in current if order(r) == best]
    values = {json.dumps(r["value"], sort_keys=True) for r in leaders}
    disagreements = [
        r
        for r in current
        if json.dumps(r["value"], sort_keys=True) not in values or len(values) > 1
    ]
    return {
        **result_metadata,
        "status": "conflict" if len(values) > 1 else "resolved",
        "selected": [] if len(values) > 1 else [citation(r) for r in leaders],
        "conflicts": [citation(r) for r in disagreements],
        "rejected": rejected,
        "superseded": sorted(superseded),
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    a = p.parse_args()
    data = json.loads(a.input.read_text())
    print(json.dumps(resolve(data["records"], data["query"], data["policy"]), indent=2))


if __name__ == "__main__":
    main()
