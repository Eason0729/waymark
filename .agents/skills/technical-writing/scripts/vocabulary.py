#!/usr/bin/env python3
"""Retrieve vocabulary candidates and save decisions that the agent supplies."""

import argparse
import fcntl
import json
import os
import re
import tempfile
import unicodedata
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_STORE = Path(__file__).resolve().parent.parent / "vocabulary.json"
REQUIRED = {
    "concept",
    "preferred_term",
    "meaning",
    "language",
    "scope",
    "reason",
    "sources",
}
OPTIONAL = {"alternatives", "part_of_speech", "example"}
SOURCE_KINDS = {"user-feedback", "wikipedia", "standard", "official-documentation"}


def normalized(value):
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text_field(value, label):
    require(
        isinstance(value, str) and bool(value.strip()), f"{label} must be nonempty text"
    )


def entry_key(entry):
    return tuple(normalized(entry[field]) for field in ("concept", "language", "scope"))


def validate_entry(entry):
    require(isinstance(entry, dict), "entry must be a JSON object")
    require(
        REQUIRED <= entry.keys(), f"missing fields: {sorted(REQUIRED - entry.keys())}"
    )
    require(not entry.keys() - REQUIRED - OPTIONAL, "entry contains unknown fields")
    for field in (REQUIRED - {"sources"}) | (OPTIONAL - {"alternatives"}):
        if field in entry:
            text_field(entry[field], field)
    require(
        bool(re.fullmatch(r"[a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{1,8})*", entry["language"])),
        "language must be a language tag such as en or zh-Hant",
    )
    alternatives = entry.get("alternatives", [])
    require(isinstance(alternatives, list), "alternatives must be an array")
    seen = {normalized(entry["preferred_term"])}
    for term in alternatives:
        text_field(term, "alternative")
        require(
            normalized(term) not in seen,
            "alternatives must be unique and differ from the preferred term",
        )
        seen.add(normalized(term))
    require(
        isinstance(entry["sources"], list) and bool(entry["sources"]),
        "sources must be a nonempty array",
    )
    for source in entry["sources"]:
        require(isinstance(source, dict), "source must be an object")
        require(
            not source.keys() - {"kind", "reference", "evidence", "verified_on"},
            "source contains unknown fields",
        )
        require(
            isinstance(source.get("kind"), str) and source["kind"] in SOURCE_KINDS,
            "invalid source kind",
        )
        text_field(source.get("reference"), "source reference")
        if source["kind"] != "user-feedback":
            url = urlparse(source["reference"])
            require(
                url.scheme in {"https", "http"} and bool(url.hostname),
                "external reference must be a URL",
            )
            if source["kind"] == "wikipedia":
                require(
                    url.hostname == "wikipedia.org"
                    or url.hostname.endswith(".wikipedia.org"),
                    "Wikipedia reference must use wikipedia.org",
                )
            require(
                isinstance(source.get("evidence"), str)
                and source["evidence"]
                in {"exact-term", "supported-phrase", "definition"},
                "invalid source evidence",
            )
            verified = source.get("verified_on")
            require(
                isinstance(verified, str)
                and bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", verified)),
                "external sources require verified_on in YYYY-MM-DD format",
            )
            date.fromisoformat(verified)


def validate_store(store):
    require(
        isinstance(store, dict) and set(store) == {"version", "entries", "unresolved"},
        "invalid store fields",
    )
    require(
        type(store["version"]) is int and store["version"] == 1,
        "unsupported store version",
    )
    require(isinstance(store["entries"], list), "entries must be an array")
    seen = set()
    for entry in store["entries"]:
        validate_entry(entry)
        key = entry_key(entry)
        require(key not in seen, f"duplicate concept, language, and scope: {key}")
        seen.add(key)
    require(isinstance(store["unresolved"], list), "unresolved must be an array")
    unresolved_ids = set()
    for item in store["unresolved"]:
        require(
            isinstance(item, dict)
            and set(item) == {"id", "reject", "use", "reason", "reference"},
            "invalid unresolved correction",
        )
        for field, value in item.items():
            text_field(value, f"unresolved {field}")
        require(item["id"] not in unresolved_ids, "duplicate unresolved id")
        unresolved_ids.add(item["id"])


def reject_duplicate_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(
        path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicate_fields
    )


def read_store(path):
    store = read_json(path)
    validate_store(store)
    return store


def save_store(path, store):
    validate_store(store)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(store, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def put_entry(path, entry, resolve):
    validate_entry(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_name(path.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        store = (
            read_store(path)
            if path.exists()
            else {"version": 1, "entries": [], "unresolved": []}
        )
        if resolve:
            require(
                any(item["id"] == resolve for item in store["unresolved"]),
                f"unknown unresolved id: {resolve}",
            )
        index = next(
            (
                i
                for i, old in enumerate(store["entries"])
                if entry_key(old) == entry_key(entry)
            ),
            None,
        )
        if index is None:
            store["entries"].append(entry)
        else:
            store["entries"][index] = entry
        if resolve:
            store["unresolved"] = [
                item for item in store["unresolved"] if item["id"] != resolve
            ]
        save_store(path, store)
    return {
        "action": "added" if index is None else "updated",
        "entry": entry,
        "resolved": resolve,
    }


def in_context(entry, args):
    language_match = not args.language or normalized(entry["language"]) == normalized(
        args.language
    )
    scope_match = not args.scope or normalized(entry["scope"]) in {
        "global",
        normalized(args.scope),
    }
    return language_match and scope_match


def find_entries(entries, queries):
    results = []
    for entry in entries:
        haystack = normalized(
            " ".join(
                str(entry.get(field, ""))
                for field in (
                    "concept",
                    "preferred_term",
                    "alternatives",
                    "meaning",
                    "scope",
                )
            )
        )
        matched = []
        for query in queries:
            query = normalized(query)
            tokens = re.findall(r"\w+", query)
            if query in haystack or (
                tokens and all(token in haystack for token in tokens)
            ):
                matched.append(query)
        if matched:
            results.append({"queries": matched, "entry": entry})
    return results


def expression_present(expression, text):
    expression = normalized(expression)
    pattern = re.escape(expression).replace(r"\ ", r"\s+")
    if expression[0].isascii() and expression[0].isalnum():
        pattern = r"(?<!\w)" + pattern
    if expression[-1].isascii() and expression[-1].isalnum():
        pattern += r"(?!\w)"
    return bool(re.search(pattern, text))


def scan_entries(entries, text):
    text = normalized(text)
    results = []
    for entry in entries:
        terms = [entry["preferred_term"], *entry.get("alternatives", [])]
        matched = [term for term in terms if expression_present(term, text)]
        if matched:
            results.append({"expressions": matched, "entry": entry})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    commands = parser.add_subparsers(dest="command", required=True)
    find = commands.add_parser("find", help="Search words and concept descriptions")
    find.add_argument("queries", nargs="+")
    scan = commands.add_parser("scan", help="Find stored expressions in a draft")
    scan.add_argument("--text-file", type=Path, required=True)
    for subparser in (find, scan):
        subparser.add_argument("--language")
        subparser.add_argument("--scope")
    put = commands.add_parser("put", help="Add or replace a complete entry")
    put.add_argument("--entry-file", type=Path, required=True)
    put.add_argument("--resolve", help="Remove an unresolved correction with this id")
    commands.add_parser("unresolved", help="List corrections that need more context")
    commands.add_parser("validate", help="Check the store structure and duplicate keys")
    args = parser.parse_args()
    try:
        if args.command == "put":
            result = put_entry(args.store, read_json(args.entry_file), args.resolve)
        else:
            store = read_store(args.store)
            if args.command == "validate":
                result = {
                    "valid": True,
                    "entries": len(store["entries"]),
                    "unresolved": len(store["unresolved"]),
                }
            elif args.command == "unresolved":
                result = {"unresolved": store["unresolved"]}
            else:
                entries = [
                    entry for entry in store["entries"] if in_context(entry, args)
                ]
                matches = (
                    find_entries(entries, args.queries)
                    if args.command == "find"
                    else scan_entries(
                        entries, args.text_file.read_text(encoding="utf-8")
                    )
                )
                result = {"matches": matches}
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (ValueError, OSError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
