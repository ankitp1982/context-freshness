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


if __name__ == "__main__":
    unittest.main()
