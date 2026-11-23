# 1. Record architecture decisions

- Status: accepted
- Date: 2026-11-21

## Context

Design choices made today need to stay understandable to future contributors, including AI agents that start each session without history. Faithful Directory is a large product with many interacting decisions (language, storage, authorization, plugin model, distribution), and several of them depend on each other.

## Decision

Record each significant decision as a numbered file in `docs/adr/`, using the format of this file: context, decision, alternatives considered, and consequences. Add an "Open" section where part of the decision is unresolved. Decisions are never edited after acceptance. A new record replaces an old one and links back to it.

Until a record is accepted it has the status `proposed` and may be edited. Records 0002 to 0013 start as `proposed` and are accepted by Filip's review.

The index of records is `README.md` in this directory. [architecture.md](../architecture/overview.md) section 14 lists the technology choices and the record for each. If a record and `architecture.md` disagree, fix the disagreement in the same change.

## Alternatives considered

- No written record: reasons live in chat history and memory, and are lost between sessions.
- Put the reasoning only in `architecture.md`: it describes the current design, not the options rejected or the conditions for revisiting them.

## Consequences

Contributors can see why the project is shaped the way it is. Reversing a decision takes a new record, which makes changes deliberate. Each decision costs a short document to write and keep indexed.
