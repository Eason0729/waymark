"""Check vocabulary retrieval and persistence with temporary stores."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import vocabulary as vocab

SCRIPT = Path(vocab.__file__).resolve()


def entry(concept="foreign key", **changes):
    result = {
        "concept": concept,
        "preferred_term": "foreign key",
        "meaning": "A relational constraint referencing another key.",
        "language": "en",
        "scope": "sql",
        "reason": "Expand the abbreviation.",
        "alternatives": ["FK"],
        "sources": [
            {"kind": "user-feedback", "reference": "User correction in this test."}
        ],
    }
    result.update(changes)
    return result


class VocabularyTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store = self.root / "vocabulary.json"

    def test_update_preserves_other_concepts_and_does_not_duplicate_key(self):
        vocab.put_entry(self.store, entry(), None)
        vocab.put_entry(self.store, entry("other concept"), None)
        changed = entry(" FOREIGN KEY ", preferred_term="referential constraint")
        result = vocab.put_entry(self.store, changed, None)
        stored = vocab.read_store(self.store)["entries"]
        self.assertEqual(result["action"], "updated")
        self.assertEqual(len(stored), 2)
        self.assertEqual(stored[0]["preferred_term"], "referential constraint")
        self.assertEqual(stored[1]["concept"], "other concept")

    def test_invalid_entry_leaves_existing_store_unchanged(self):
        vocab.put_entry(self.store, entry(), None)
        before = self.store.read_bytes()
        with self.assertRaises(ValueError):
            vocab.put_entry(self.store, entry(sources=[]), None)
        self.assertEqual(self.store.read_bytes(), before)

    def test_external_evidence_requires_source_and_date(self):
        source = {
            "kind": "wikipedia",
            "reference": "https://en.wikipedia.org/wiki/Foreign_key",
            "evidence": "exact-term",
            "verified_on": "2026-10-08",
        }
        vocab.validate_entry(entry(sources=[source]))
        for changes in (
            {"verified_on": "2026-02-30"},
            {"reference": "https://wikipedia.org.example.com/page"},
            {"evidence": ["exact-term"]},
            {"kind": []},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                vocab.validate_entry(entry(sources=[source | changes]))

    def test_corrupt_or_duplicate_store_is_not_overwritten(self):
        vocab.put_entry(self.store, entry(), None)
        store = vocab.read_store(self.store)
        store["entries"].append(entry())
        self.store.write_text(json.dumps(store))
        before = self.store.read_bytes()
        with self.assertRaises(ValueError):
            vocab.put_entry(self.store, entry("new concept"), None)
        self.assertEqual(self.store.read_bytes(), before)
        self.store.write_text('{"version": 1, "version": 1}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            vocab.read_json(self.store)

    def test_resolve_removes_only_the_named_correction(self):
        corrections = [
            {
                "id": label,
                "reject": "old",
                "use": "unclear",
                "reason": "Missing scope.",
                "reference": "Original skill.",
            }
            for label in ("legacy-01", "legacy-02")
        ]
        vocab.save_store(
            self.store, {"version": 1, "entries": [], "unresolved": corrections}
        )
        before = self.store.read_bytes()
        with self.assertRaises(ValueError):
            vocab.put_entry(self.store, entry(), "missing")
        self.assertEqual(self.store.read_bytes(), before)
        vocab.put_entry(self.store, entry(), "legacy-01")
        store = vocab.read_store(self.store)
        self.assertEqual(len(store["entries"]), 1)
        self.assertEqual([item["id"] for item in store["unresolved"]], ["legacy-02"])

    def test_retrieval_uses_alternatives_and_concept_descriptions(self):
        for query in ("FK", "relational constraint", "FOREIGN KEY"):
            self.assertEqual(len(vocab.find_entries([entry()], [query])), 1)
        self.assertEqual(vocab.find_entries([entry()], ["begin phase"]), [])
        context = SimpleNamespace(language="en", scope="sql")
        self.assertTrue(vocab.in_context(entry(scope="global"), context))
        self.assertFalse(vocab.in_context(entry(language="zh-Hant"), context))
        self.assertFalse(vocab.in_context(entry(scope="another project"), context))

    def test_scan_handles_word_boundaries_and_chinese(self):
        lookup = entry(
            "lookup", preferred_term="查出", alternatives=["解析"], language="zh-Hant"
        )
        self.assertEqual(vocab.scan_entries([entry()], "AFK fork FKish"), [])
        matches = vocab.scan_entries([entry(), lookup], "Use FK here. 在此解析資料。")
        self.assertEqual(len(matches), 2)
        self.assertEqual(matches[0]["expressions"], ["FK"])
        self.assertEqual(matches[1]["expressions"], ["解析"])
        self.assertEqual(len(vocab.scan_entries([entry()], "FOREIGN\n KEY")), 1)

    def test_default_store_resolves_from_another_working_directory(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "validate"],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["valid"])

    def test_concurrent_writes_preserve_every_entry(self):
        processes = []
        for number in range(8):
            source = self.root / f"entry-{number}.json"
            source.write_text(json.dumps(entry(f"concept {number}")))
            processes.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        str(SCRIPT),
                        "--store",
                        str(self.store),
                        "put",
                        "--entry-file",
                        str(source),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
            )
        for process in processes:
            _, errors = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, errors)
        self.assertEqual(len(vocab.read_store(self.store)["entries"]), 8)


if __name__ == "__main__":
    unittest.main()
