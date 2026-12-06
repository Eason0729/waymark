---
name: technical-writing
description: >-
  Write precise technical prose in English or Traditional Chinese.
  Use for documentation, code comments, review findings, status reports, and commit or pull request descriptions.
  Also use when the user questions technical wording, terminology, or structure.
---

# Technical writing

Apply the sentence rules below and the project's vocabulary choices.
These rules adapt selected principles from ASD-STE100 Simplified Technical English (STE).
The vocabulary database does not replace the official STE dictionary for compliance checks.

## Write precise prose

- Keep each sentence focused on one main point.
- Prefer English sentences of 20 words or fewer.
- Use longer sentences when they preserve clarity.
- Remove unnecessary words and repeated statements.
- Preserve the author's intent and level of certainty.
- When you edit, preserve whether the author states an opinion or asks a question.
- Keep the scope of an edit within the supplied content.
- Name the object or operation precisely.
- If a general noun permits multiple interpretations, add a qualifier.
- Put a short qualifier before the noun, not in a clause after the noun.
  The reader then knows the object when the reader reaches the noun.
  Write "the Cloudflare tunnel token", not "the token that Cloudflare issues for the tunnel".
- Use the complete technical term.
- Use distinct terms for different concepts, even when the concepts are closely related.
- Describe the operation that the implementation performs.
- Use active voice in instructions.
- In descriptions, name the actor when you know the actor.
- Do not invent an actor to avoid passive voice.
- If a condition controls an instruction, state the condition first.
- State what happens, not what is excluded from an exception.
  Do not combine a negative verb, such as "skip" or "ignore", with "only" or "not".
  The reader must then invert the statement twice.
- Make each sentence readable without an earlier step or section.
  Repeat the noun instead of a reference such as "in step 3" or "the tables above".
- Put the main point first and the evidence last.
  Put a code location after the claim that it supports.
- Include the words that identify the actor, action, object, and necessary condition.
- Use a pronoun only when the reader can identify one clear referent.
- Describe component behavior without human intentions or metaphors.
- Preserve exact names in code, commands, and quoted text.
- Rename identifiers only when the requested work includes that change.

Examples of distinct concepts:

- A database and a database management system are different concepts.
- Scheduling, enqueueing, and dispatching describe different operations.

Examples of sentence structure:

> The reviewer accepted the reported behavior and closed the review comment.
>
> If the token has expired, retry the request with a valid token.

Examples of a statement that the reader can read forward:

> Not: The check in the previous section skips only public routes.
>
> Better: The proxy authenticates each request to a private route.

## Select technical terms

Use [scripts/vocabulary.py](scripts/vocabulary.py) to search the vocabulary database.
Resolve the script path relative to this skill directory.

```bash
uv run --no-project scripts/vocabulary.py find "term" "concept"
uv run --no-project scripts/vocabulary.py scan --text-file target/draft.md
```

1. Identify the concept that the term describes.
2. Search for the term, its alternatives, and the concept.
3. Check the meaning, language, and scope of each matching entry.
4. If an entry describes the same concept, use its preferred term.
5. If no entry matches, check the relevant Wikipedia article.
6. Confirm that the article uses the term for the same concept.
7. Distinguish an exact term from a descriptive phrase that the article supports.
8. If Wikipedia does not support the term, check the relevant standard or official documentation.
9. If no source supports the term, describe the concept with plain words.

Reuse stored evidence when the meaning and scope still apply.
If the evidence is uncertain or the source has changed, verify the term again.
Do not treat similar spelling as evidence of the same concept.
Do not treat a word's presence on Wikipedia as approval for every meaning.
Do not reject a term only because Wikipedia does not contain it.
An absent database entry does not forbid a word.

For optimistic concurrency control (OCC), Wikipedia labels one phase "Begin."
The phrase "begin phase" describes that phase.
See [the OCC phases](https://en.wikipedia.org/wiki/Optimistic_concurrency_control#Phases_of_optimistic_concurrency_control).

## Maintain approved terms

When the user questions or corrects a term, read [vocabulary.md](vocabulary.md).

- If an existing entry covers the correction, update that entry.
- Otherwise, add an entry when the correction establishes a reusable vocabulary choice.
- Record the preferred term, meaning, language, scope, and reason.
- Record alternative terms when the feedback identifies them.
- Include a source when the choice depends on an external definition.
- Do not add an entry for an isolated spelling or grammar error.
- Do not add every technical term that appears in a draft.
- Do not create a second preferred term for the same concept, language, and scope.
- Do not apply unresolved entries as approved vocabulary rules.

Before you finalize prose, check each sentence for unnecessary words and combined independent points.
If an English sentence exceeds about 20 words, try to shorten or split it.
For edits, compare the revision with the source for changes in meaning, certainty, or scope.
Then scan the draft with the vocabulary helper.
Check each match's meaning and scope before you revise the prose.
The helper retrieves candidates; the agent decides whether a rule applies.

## Write the specification

When you write `spec.md`, also follow the technical writing rules in `AGENTS.md`.

## Write documentation

When you write documentation or code comments, read [documentation.md](documentation.md).

## Edit this skill

Apply these rules to this file and its supporting instructions.

- Use direct commands for instructions.
- Write one instruction per sentence.
- Use complete sentences.
- Do not use contractions.
- Use the same term for the same concept.
- Define abbreviations before their first use.
- State conditions before the instructions they control.
- Check that each example follows its rule.

Use these checks for prose, not code, command examples, or quoted terms.
