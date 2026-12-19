"""Resolve dated knowledge records without treating recency as authority."""

import argparse
import datetime as dt
import json
from pathlib import Path


def instant(text: str) -> dt.datetime:
    parsed = dt.datetime.fromisoformat(text)
    if parsed.utcoffset() is None:
        raise ValueError("timestamps must include an offset")
    return parsed


def resolve(records: list[dict], query: dict, policy: dict) -> dict:
    now = instant(query["at"])
    ranks = policy["authority_rank"]
    permitted = set(query["grants"])
    revisions = query["revisions"]
    applicable, rejected = [], []
    ids = set()
    for record in records:
        # Never disclose inaccessible record IDs, contents or existence in the result.
        if not set(record["requires"]).issubset(permitted):
            continue
        if record["key"] != query["key"] or record["scope"] not in {
            query["scope"],
            "global",
        }:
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
        elif record.get("repo") and (
            record["repo"] not in revisions
            or revisions[record["repo"]] != record.get("revision")
        ):
            reason = "stale or unknown revision"
        if reason:
            rejected.append({"id": record["id"], "reason": reason})
        else:
            applicable.append(record)
    if not applicable:
        return {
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

    def order(r):
        return (ranks[r["authority"]], int(r["scope"] == query["scope"]))

    best = max(map(order, current))
    leaders = [r for r in current if order(r) == best]
    values = {json.dumps(r["value"], sort_keys=True) for r in leaders}
    disagreements = [
        r
        for r in current
        if json.dumps(r["value"], sort_keys=True) not in values or len(values) > 1
    ]

    def cited(r):
        return {
            k: r[k]
            for k in ("id", "value", "source", "authority", "scope", "effective_at")
        }

    return {
        "status": "conflict" if len(values) > 1 else "resolved",
        "selected": [] if len(values) > 1 else [cited(r) for r in leaders],
        "conflicts": [cited(r) for r in disagreements],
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
