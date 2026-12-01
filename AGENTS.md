# What's waymark

See README.md

## Waymark's scope

waymark will NOT fix everything.

waymark deserve a simple/reviewable implementation, in code(like rate limiting) prioritize simplicity instead of performance.

## Common mistake

- mis-interrept of vocabulary: claude used to be mess up enrollment and registration.
- inventing terms: don't coin a term unless that's common practice.

## Feature map

The initial spec in `./feature-map.md`.

- When conflict with feature map, follow feature map.
- When ambiguous, ask user.
- Do not edit, if user request a feature on feature map, ask user to modify feature map first.
- Security is not a feature, it's common practice.

### Technical writing

- keep common sense out of writing.
- Use few word and technical term on spec.md:
  - waymark is a centralized distributed system: few word hint the reader that we don't solve "Byzantine Generals Problem".
  - don't write exact step of how to do token rotation, just write token rotation.

## Temporary files and caches

Do not use /tmp. It is tmpfs and consumes real memory; this system has no disk swap.
Build scripts place generated files, build caches and scratch files under Cargo's OUT_DIR, within ./target by default.

## git branch

Always use main branch unless explicitly asked.
