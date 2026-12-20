import unittest

from resolve import resolve

NOW = "2026-11-29T18:00:00-08:00"
QUERY = {
    "key": "renewal-owner",
    "scope": "billing",
    "at": NOW,
    "grants": ["internal"],
    "revisions": {"service": "abc"},
}
POLICY = {"authority_rank": {"adr": 3, "code": 2, "chat": 1}}


def record(id, value, **kw):
    return {
        "id": id,
        "value": value,
        "key": "renewal-owner",
        "scope": "billing",
        "authority": "adr",
        "requires": ["internal"],
        "source": f"docs/{id}.md",
        "effective_at": "2026-01-01T00:00:00Z",
        **kw,
    }


class ResolutionTests(unittest.TestCase):
    def check(self, *records):
        return resolve(records, QUERY, POLICY)

    def test_authority_beats_recency(self):
        r = self.check(
            record("adr", "billing"),
            record(
                "chat",
                "checkout",
                authority="chat",
                effective_at="2026-11-28T00:00:00Z",
            ),
        )
        self.assertEqual(r["selected"][0]["id"], "adr")
        self.assertEqual(r["conflicts"][0]["id"], "chat")

    def test_equal_authority_conflict_requires_decision(self):
        r = self.check(
            record("one", "billing"),
            record("two", "checkout", effective_at="2026-10-01T00:00:00Z"),
        )
        self.assertEqual(r["status"], "conflict")
        self.assertEqual(r["selected"], [])
        self.assertEqual(len(r["conflicts"]), 2)

    def test_explicit_supersession(self):
        r = self.check(
            record("one", "billing"),
            record(
                "two",
                "checkout",
                effective_at="2026-10-01T00:00:00Z",
                supersedes=["one"],
            ),
        )
        self.assertEqual(r["selected"][0]["value"], "checkout")
        self.assertEqual(r["superseded"], ["one"])

    def test_lower_authority_cannot_supersede(self):
        r = self.check(
            record("one", "billing"),
            record(
                "two",
                "checkout",
                authority="chat",
                effective_at="2026-10-01T00:00:00Z",
                supersedes=["one"],
            ),
        )
        self.assertEqual(r["selected"][0]["value"], "billing")

    def test_revision_and_revocation(self):
        r = self.check(
            record("stale", "old", repo="service", revision="xyz"),
            record("revoked", "old", revoked_at=NOW),
            record("good", "billing", repo="service", revision="abc"),
        )
        self.assertEqual(r["selected"][0]["id"], "good")
        self.assertEqual(len(r["rejected"]), 2)

    def test_inaccessible_information_not_disclosed(self):
        public = self.check(record("good", "billing"))
        both = self.check(
            record("good", "billing"), record("hidden", "secret", requires=["admin"])
        )
        self.assertEqual(public, both)

    def test_unknown_and_future(self):
        r = self.check(
            record("future", "new", effective_at="2027-01-01T00:00:00Z"),
            record("untrusted", "new", authority="unknown"),
        )
        self.assertEqual(r["status"], "unknown")
        self.assertEqual(len(r["rejected"]), 2)

    def test_scope_preference(self):
        r = self.check(
            record("global", "checkout", scope="global"), record("local", "billing")
        )
        self.assertEqual(r["selected"][0]["id"], "local")

    def test_offset_required(self):
        with self.assertRaises(ValueError):
            self.check(record("bad", "billing", effective_at="2026-01-01T00:00:00"))

    def test_null_revision_map_cannot_authorize_a_repository_record(self):
        query = {**QUERY, "revisions": {"service": None}}
        evidence = (
            record("missing", "old", repo="service"),
            record("null", "old", repo="service", revision=None),
            record("empty-repo", "old", repo="", revision="abc"),
            record("wrong-type", "old", repo=["service"], revision="abc"),
        )
        result = resolve(list(evidence), query, POLICY)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(
            {row["reason"] for row in result["rejected"]}, {"stale or unknown revision"}
        )
        self.assertEqual(len(result["rejected"]), len(evidence))

    def test_revision_and_policy_are_identifiable_in_the_decision(self):
        evidence = record(
            "code", "billing", authority="code", repo="service", revision="abc"
        )
        result = self.check(evidence)
        self.assertEqual(result["selected"][0]["repo"], "service")
        self.assertEqual(result["selected"][0]["revision"], "abc")
        changed = resolve(
            [evidence],
            QUERY,
            {"authority_rank": {"code": 4}, "known_grants": ["internal"]},
        )
        self.assertNotEqual(changed["policy_sha256"], result["policy_sha256"])

    def test_inaccessible_invalid_metadata_cannot_change_the_result(self):
        evidence = record("same-id", "billing")
        hidden = record(
            "same-id",
            "private",
            requires=["admin"],
            effective_at="bad timestamp",
            repo=[],
        )
        malformed = record(
            "invalid-grants",
            "also private",
            requires="internal",
            effective_at="bad timestamp",
        )
        self.assertEqual(self.check(evidence), self.check(evidence, hidden, malformed))
        with self.assertRaisesRegex(ValueError, "grants"):
            resolve(
                [evidence],
                {**QUERY, "grants": ["unknown"]},
                {**POLICY, "known_grants": ["internal"]},
            )

    def test_backdated_record_is_absent_until_recorded(self):
        earlier = record("one", "billing")
        correction = record(
            "two",
            "checkout",
            effective_at="2026-10-01T00:00:00Z",
            recorded_at="2026-11-30T02:00:01Z",
            supersedes=["one"],
        )
        self.assertEqual(self.check(earlier), self.check(earlier, correction))
        result = resolve(
            [earlier, correction], {**QUERY, "at": "2026-11-30T02:00:01Z"}, POLICY
        )
        self.assertEqual(result["selected"][0]["value"], "checkout")

    def test_revoked_successor_no_longer_supersedes_live_predecessor(self):
        earlier = record("one", "billing")
        newer = record(
            "two",
            "checkout",
            effective_at="2026-10-01T00:00:00Z",
            revoked_at=NOW,
            supersedes=["one"],
        )
        self.assertEqual(self.check(earlier, newer)["selected"][0]["value"], "billing")


if __name__ == "__main__":
    unittest.main()
