# Contributing

Thanks for your interest in contributing to waymark.

Waymark is a personal project with two directions:

- **Simple:** prefer code that is simple to review. Performance is a lower priority when the implementation is sound.
- **Opinionated:** the intended way to use waymark changes only when the original author changes how they use it.

## Pull requests

Target `main` and open a pull request. Waymark is a small project and needs few rules.

- Run `just check` before you open the pull request(or CI will catch that).
- Propose a new feature as a change to [feature-map.md](feature-map.md) first.

## Agents

Waymark is also a test ground for agentic development. Agent-written contributions are welcome. Low-effort contributions are not.

## Documentation

As part of testing(agentic development), waymark focus *a lot* on documantation.

- Follow the [technical-writing](.agents/skills/technical-writing/SKILL.md) skill.
- Do not add Markdown documents other than `feature-map.md`. If a change needs another Markdown document, waymark may be bloated and need a trim.
- Keep README.md user-facing. README.md does not mention agents.

## Code of conduct

Waymark follows the [Rust Code of Conduct](https://www.rust-lang.org/policies/code-of-conduct).
