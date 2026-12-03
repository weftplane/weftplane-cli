# Contributing to weftplane-cli

Thank you for your interest in contributing. This repository is part of the
[Weftplane](https://github.com/weftplane/weftplane) platform.

## Commit messages

This project follows [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>)!: <description>

[optional body]
```

Allowed types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`,
`build`, `perf`, `revert`. Append `!` (or a `BREAKING CHANGE:` footer) for
breaking changes. CI enforces the subject format on every push.

## Developer Certificate of Origin (DCO)

All contributions must be signed off under the
[DCO](https://developercertificate.org/), certifying that you are entitled to
submit the contribution. Sign every commit with:

```sh
git commit -s
```

This adds a `Signed-off-by: Name <email>` trailer to the commit message.
PRs containing unsigned commits cannot be merged.

## Golden tests and the contract page

Human-visible command output is pinned by golden tests in `tests/golden/`;
regenerate them with `make update-goldens` and include them in the same PR
as the output change. If the PR changes commands or flags, regenerate
`docs/contract.md` with `make contract-page` — CI fails on a stale page.

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
