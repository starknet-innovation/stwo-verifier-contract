# Contributing

## Set up

Install the tool versions this repository pins (see `.tool-versions`), then turn on the commit hook
once per clone:

```sh
git config core.hooksPath .githooks
```

## Check your change

```sh
./scripts/check.sh          # format, lint, build and tests
./scripts/check.sh --fast   # the same without tests; this is what the commit hook runs
```

CI runs `./scripts/check.sh` on every pull request. A change is ready when it passes.

## Where things go

- `src/` holds production code. Tests go in `tests/acceptance`, `tests/unit` or `tests/integration`, with data and helpers in `tests/fixtures` and `tests/support`.

## Pull requests

Keep each pull request to one purpose. Say what changed, why, and which checks you ran.
