# Plans

Plans are working documents for multi-step changes: what will be built, in what order,
by which agent, and how we will know it worked. They are written **before** the work, and
updated as it lands.

- `docs/` holds what *is* (architecture, ADRs: decisions that stand).
- `plans/` holds what we are *about to do*, and its status.

When a plan is done, it moves to `.archive/plans/` and its open follow-ups move to
`backlog.md` (see `.archive/README.md`).

Naming: `NNNN-<slug>.md`. Every plan has: Goal, Scope (in/out), Design summary, Work breakdown
(owner agent, files, proving test), Gates, Status.
