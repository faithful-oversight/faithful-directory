# CLAUDE.md

Follow [AGENTS.md](AGENTS.md). It holds every working rule for this repository.

Claude-specific notes:

- First action in any new session, or after several hours: fetch `main`, read `CHECKPOINT.md` and what changed since its last checkpoint, and list open pull requests (`gh pr list`).
- Commit messages end with `Co-Authored-By: Claude <model name> <noreply@anthropic.com>`, naming the model actually used.
- Work on a branch named `claude/<topic>` and open a pull request. Never push to `main`.
- Do not write personal summaries of the maintainer into this repository. Record only what the source material says, and mark gaps `[CONFIRM WITH FILIP]`.
- When a session produces a new decision or fact, update the matching file under `docs/` (an ADR in `docs/adr/`, or the overview or roadmap) and add an entry under `Unreleased` in `CHANGELOG.md`, in the same pull request.
