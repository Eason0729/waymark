# Documentation

## Decide what to document

Document facts that names and types do not explain.
Include contracts, constraints, design reasons, and surprising behavior when the reader needs that information.
Do not assume that every reader knows a specialized algorithm.

Apply the deletion test to each comment:

1. Delete the words that restate the name, type, or signature of the item.
2. If nothing remains, delete the comment.
3. If a fact remains, keep only that fact.

Write no comment by default.
Add a comment only for a fact that the reader cannot get from the name, the signature, or the code.
Write the comment as one line.
If a comment needs more than one line, tell the user which comment and why.

For example, `supportPDF` does not need a comment that says "Supports PDF."
A version field can still need documentation about when the program updates or compares that field.

Do not copy a comment from neighboring code because it looks like a convention.
Judge each comment with the deletion test.

## Write the comment

- Write code comments in English.
  To refer to a user interface label in another language, use its English name.
- Start with the standard term for the result: "Top-k searchable chunks nearest to `$vec`."
- Do not write what the code does not do.
  A reader takes such a sentence as a hint that other code does it.
  Keep the sentence only if a reader would expect the opposite behavior.
- Do not write what is common sense from the context.

## Choose the location

Place each fact at the level where it applies.

| Scope | Location |
|---|---|
| A concept across the codebase | A Markdown document (`README.md`, `spec.md`) |
| A concept across several types | Module documentation (`//!`) |
| A type's responsibility | Type documentation |
| A method's contract | A documentation comment above the method |
| A reason or constraint for a statement | An inline comment above the statement |

Define each fact once.
From other locations, refer to that definition.

## Describe contracts and implementation

In method documentation, describe the interface contract.
Include relevant inputs, results, preconditions, side effects, and failure behavior.
Keep implementation reasons in inline comments near the relevant code.
Do not put a reason, a log message, or the table that the code reads in method documentation.

For example, place the reason for a transaction's isolation level immediately above the statement that starts the transaction.
Explain which behavior requires that isolation level.
Do not describe only what the transaction call already says.

## Common failures

| Wrote | Failure | Instead |
|---|---|---|
| `/// The route's hostname.` on `RouteDetails::hostname` | Restates the name. | Delete. |
| `/// The challenge for an upgrade; a fresh one for each request.` on `challenge()` | The first part restates the name. | `/// A fresh challenge for one upgrade request.` |
| `/// Whether the route is active.` on `RouteDetails::active` | Restates the field name. | `/// Whether the current installation session serves the route.` |
| `/// get the installation session` on `session()` | Restates the name. | Delete. |
| `/// The proxy does not cache responses.` | States what the code does not do. | Delete. |
| `// Verify the CSRF header first, or a forged request reaches the handler.`, copied from a sibling handler | The code obviously checks the header. | Delete. |
| `/// Rejects with 403 a user who is not an administrator. Runs behind require_login.` on `require_admin` | The name and the body already say it. | Delete. |
