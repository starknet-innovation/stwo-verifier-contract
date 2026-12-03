# Working agreement

This file is for people and coding agents working in this repository.

- Read `README.md` before changing anything.
- Keep changes small: one purpose per branch and pull request.
- Run `./scripts/check.sh` before you push, and report which checks actually ran.
- A missing tool is a failure, not a reason to skip a check.
- Do not loosen a check, delete a test or lower a version pin to get a green run. Say what is
  failing instead.
- Put tests where `CONTRIBUTING.md` says they go. Never delete or weaken one to pass a check.
- Tool versions are pinned and the lockfile is committed. Upgrade them in their own change.
- Never commit secrets, keys or `.env` files.
