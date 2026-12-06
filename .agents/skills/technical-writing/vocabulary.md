# Vocabulary database

Use [scripts/vocabulary.py](scripts/vocabulary.py) to read and change [vocabulary.json](vocabulary.json).
Resolve all paths below relative to this skill directory.
Run the helper with `uv run --no-project scripts/vocabulary.py`.

## Find relevant entries

Search for terms and concepts before you select technical vocabulary.

```bash
uv run --no-project scripts/vocabulary.py find "foreign key" "referential constraint"
uv run --no-project scripts/vocabulary.py scan --text-file target/draft.md
```

The helper returns candidates, not semantic decisions.
Check each candidate's meaning, language, and scope.
Try another query if the first query does not express the stored concept.
Use `--language` or `--scope` when the writing context supplies those constraints.
Scope filtering includes global entries.

## Record a decision

Create a JavaScript Object Notation (JSON) entry after the user's feedback establishes a reusable vocabulary choice.
Use the existing concept name when you update a matching entry.

Required fields:

| Field | Meaning |
|---|---|
| `concept` | A stable name for the concept |
| `preferred_term` | The expression to use |
| `meaning` | The definition that distinguishes this concept |
| `language` | The language of the prose, such as `en` or `zh-Hant` |
| `scope` | The domain or project where the choice applies; use `global` only for general choices |
| `reason` | The wording problem that the choice prevents |
| `sources` | Feedback or external evidence for the decision |

Use `alternatives` for expressions that the preferred term replaces within this meaning and scope.
Use `part_of_speech` when grammar limits the choice.
Use `example` when an example clarifies the decision.

For each source, record its `kind` and `reference`.
Use `user-feedback`, `wikipedia`, `standard`, or `official-documentation` as the source kind.
For external sources, also record `evidence` and `verified_on`.
Use `exact-term`, `supported-phrase`, or `definition` as the evidence value.
Use a source URL as the external reference.
Write verification dates as `YYYY-MM-DD`.
Verify the source before you record a date.
Do not invent a preferred term when the feedback supplies no clear choice.

Save the entry with the helper.

```bash
uv run --no-project scripts/vocabulary.py put --entry-file target/vocabulary-entry.json
uv run --no-project scripts/vocabulary.py validate
```

The helper updates entries by concept, language, and scope.
Supply the complete entry when you update it.
Preserve evidence and alternatives that still apply.
It preserves unrelated entries.
It rejects duplicate keys and invalid entries.
It does not verify source contents or decide whether concepts match.

## Recover old corrections

The `unresolved` collection preserves old corrections whose meaning, scope, or replacement needs more context.
Do not treat these corrections as approved entries.
Inspect them only when the user's feedback concerns an old correction.

```bash
uv run --no-project scripts/vocabulary.py unresolved
uv run --no-project scripts/vocabulary.py put --entry-file target/vocabulary-entry.json --resolve legacy-01
```

Use `--resolve` only when the new entry accounts for that old correction.
The helper removes the old correction after it saves the approved entry.

## Check a draft

Scan the draft before you finalize the prose.
The scan finds stored expressions in plain text.
It can also match code and quotations.
Preserve exact identifiers and quotations when you review those matches.
Revise prose only when an entry describes the same concept and scope.

For experiments, select a temporary store with `--store` before the command.

```bash
uv run --no-project scripts/vocabulary.py --store target/vocabulary.json validate
```
