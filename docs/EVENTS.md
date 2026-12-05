# Events

Sentinel has traces, logs and dead-letter queues for every event that flows through it. This is
the one for the people and agents building it.

Every work session starts with an entry here. The entry says what the hour is trying to move and
pays the mandatory toll: one dry, nerdy aside. The substance lives one hop away in
`progress/YYYY-MM-DD.md`. The destination lives in [`objectives.md`](objectives.md) and is allowed
to move — silently is not.

## Rules of the log

- **Newest first.** Add new entries directly under this section. Never rewrite an old entry;
  a correction is a new entry that points at the old number.
- **One entry per session**, and at least one per hour of continuous work — the log is a pulse,
  not a post-mortem. A session that crosses midnight UTC keeps the hour it started in.
- **The joke is mandatory.** If an hour cannot be described in one dry aside, it has not been
  understood yet.
- **Substance over ceremony.** The linked hourly record carries intent, changes, evidence and
  next steps. This file is the index, not the essay.
- **Evidence, not vibes.** Status claims point at a path, a command, or a commit.

Template:

```
### NNNN · YYYY-MM-DD HH:MMZ · Title
`branch` @ `base-sha` → [hourly record](progress/YYYY-MM-DD.md#s-nnnn-slug)

> one-line nerdy aside

**Intent.** What this session is trying to move, in two sentences at most.
```

---

### 0022 · 2026-12-05 08:06Z · The stack watches itself, the analysts get one door, and the page speaks plainly (numbered 0021 on its branch; renumbered at merge)
`feat/local-stack-monitoring` @ `50172f1` → [hourly record](progress/2026-12-05.md#s-0022-the-stack-watches-itself-the-analysts-get-one-door-and-the-page-speaks-plainly)

> The egress check's first finding was an allowlist of one host that held zero hosts, because shell
> `read` ignores a last line with no newline. Failing closed by accident still fails closed, but it
> is not a design.

**Intent.** Run the ADR 0005 topology locally with the monitoring of ADR 0016. Prove that LLM
traffic can leave only through the allow-listing proxy. Give a non-technical reader a plain-English,
read-only status page.

---

### 0021 · 2026-12-05 08:19Z · Two languages, one opinion about your configuration
`feat/config-libs` @ `50172f1` → [hourly record](progress/2026-12-05.md#s-0021-two-languages-one-opinion-about-your-configuration)

> The Python and Rust libraries now agree byte for byte on 133 cases. The hardest one was a
> backslash: to Python it was part of a host name, to a browser it was a slash, and to an
> attacker it was a door.

**Intent.** Merge plan 0008 C3 and C4: the Rust crate and Python package that evaluate the
production profile, proven identical by the shared vectors.

### 0020 · 2026-12-05 05:20Z · A place for everything, and an archive for the rest
`develop` @ `310c2a9` → [hourly record](progress/2026-12-05.md#s-0020-a-place-for-everything-and-an-archive-for-the-rest)

> Archiving a plan meant first moving out the parts still in use. Most of a "done" document turned
> out to be load-bearing.

**Intent.** Tidy `docs/` into folders and move finished plans and stale reports to `.archive/`,
without losing anything still in use.

---

### 0019 · 2026-12-05 04:30Z · The queue, said plainly
`develop` @ `ffc9237` → [hourly record](progress/2026-12-05.md#s-0019-the-queue-said-plainly)

> Writing down what the bus does turned up two things it does not do. Documentation: the only
> debugger that runs on prose.

**Intent.** Explain the RabbitMQ message queue in its simple form in one file, and outline the
model gateway every S2 model call would go through.

---

### 0018 · 2026-12-04 12:15Z · One switch to rule them, and a registry to find them
`feat/prod-profile` @ `f9b727c` → [hourly record](progress/2026-12-04.md#s-0018-one-switch-to-rule-them-and-a-registry-to-find-them)

> Four review rounds to agree what "production" means. The fourth found that `x=5` is, to a log
> filter, a perfectly reasonable way to say "tell me everything". Configuration is just input with
> better manners.

**Intent.** Accept ADR 0015 and plan 0008: one `SENTINEL_ENV` switch, prod rules per service,
file-based secrets, one flag registry with gates, and stage flags that can never silence S0.

### 0017 · 2026-12-04 10:42Z · Release housekeeping: develop meets main, the README catches up
`claude/inspiring-mccarthy-yy5xwp` @ `307699a` → [hourly record](progress/2026-12-04.md#s-0017-release-housekeeping-develop-meets-main-the-readme-catches-up)

> The README listed ADRs up to 0008 while 0013 was being argued over. A status table is a
> photograph, and this one had started to look like a family portrait from before the twins.

**Intent.** Open the release PR, sync `develop` with `main`, mark ADR 0013 Accepted now that its
branch has merged, and bring the README's areas and honest status up to date with develop.

---

### 0016 · 2026-12-04 10:08Z · Four merges and a map of the ML country
`develop` @ `1ddfd47` → [hourly record](progress/2026-12-04.md#s-0016-four-merges-and-a-map-of-the-ml-country)

> Type 1 meant both "host" and "domain"; now the name breaks the tie. Overloaded identifiers:
> the original homograph attack, committed by a standards body.

**Intent.** Land ADR 0013 and plan 0006 C2b, close the attribution analyst's tool, and write the
design guide for an ML pipeline with agentic anomaly analysis that the user asked for.

---

### 0015 · 2026-12-04 09:43Z · The product learns to refuse itself, like the code does
`claude/inspiring-mccarthy-yy5xwp` @ `1ddfd47` → [hourly record](progress/2026-12-04.md#s-0015-the-product-learns-to-refuse-itself-like-the-code-does)

> The code has scored itself against labels it is not allowed to see since day one. The pitch had
> no such rule. Asymmetric distrust is still a hope with extra steps.

**Intent.** Open a product track (`docs/product/`): a competency standard with evidence levels,
a readiness framework for ideas and prototypes, and a register seeded from the README goals.

---

### 0014 · 2026-12-04 07:10Z · Reviews close, five branches land
`develop` @ `a6630e2` → [hourly record](progress/2026-12-04.md#s-0014-reviews-close-five-branches-land)

> Four sessions, one `develop`, and two of them both called themselves 0008. Distributed systems:
> the hard problems are naming things, numbering things, and numbering things.

**Intent.** Land the reviewed work: the P0 fingerprint library and plan 0006 C2 (observable types),
and settle the fingerprint rule format before P2 freezes it.

---

### 0013 · 2026-12-04 08:34Z · The loops reach the wire
`feat/detection-loop-schema` @ `878f457` → [hourly record](progress/2026-12-04.md#s-0013-the-loops-reach-the-wire)

> An enum with three values took one schema line, two mirrors, a drift mutation and a reviewer. That
> is the price of a contract, and it is still cheaper than finding out from a consumer.

**Intent.** Carry ADR 0010's detection loops through the canonical model: schema, Rust and Python
mirrors, examples, and the analysis runner that writes notes.

---

### 0012 · 2026-12-04 06:59Z · The release ships, and main grows a lock
`docs/record-release-and-protection` @ `c2c6dd1` → [hourly record](progress/2026-12-04.md#s-0012-the-release-ships-and-main-grows-a-lock)

> Branch protection is the only security control whose failure mode is "you, specifically, are
> no longer allowed to do the thing you were about to regret".

**Intent.** Record the toolchain pin, the first green `verify`, the PR #5 release and the branch
protection that now enforces the PR-only rule for `main` on the server.

### 0012 · 2026-12-04 06:50Z · The analysts get a mailbox
`feat/analysis-bus-poc` @ `16ad41a` → [hourly record](progress/2026-12-04.md#s-0012-the-analysts-get-a-mailbox)

> The topology file has described three exchanges, six queues and four users for weeks without a
> single message passing through them: a very well-documented ghost town.

**Intent.** Review the analysis path downstream of ingestion, put RabbitMQ between incident
bundles and the agent network (a Python bridge stands in for the unbuilt Rust correlator), and
refactor the agent network into an orchestrated, gated service with its own network-level evals.
### 0011 · 2026-12-04 05:59Z · Step C stops guessing what the source meant (numbered 0008 on its branch; renumbered at merge)
`docs/plan-0006-step-c` @ `8c603d4` → [hourly record](progress/2026-12-04.md#s-0011-step-c-stops-guessing-what-the-source-meant)

> OCSF has no observable type for a domain, only for a host name, so `dc01.corp.example` is a
> host when it logs on and a domain when someone asks DNS about it. Identity is contextual, even
> for strings.

**Intent.** Settle plan 0006 step C's open design questions (M1, 7045 actor, empty endpoints,
observable types, subjects, optional fields, case, who writes expected OCSF). Turn them into a
work breakdown that agents can build without guessing.
### 0010 · 2026-12-04 06:07Z · The pipeline learns to write its own obituaries (numbered 0008 on its branch; renumbered at merge)
`feat/pipeline-p6a` @ `8c603d4` → [hourly record](progress/2026-12-04.md#s-0010-the-pipeline-learns-to-write-its-own-obituaries)

> The broker's own dead-letter note says only `x-death`, which is accurate in the way a coroner
> writing "stopped" is accurate.

**Intent.** Plan 0007 P6a: the topology contract lets the `pipeline` user publish to
`sentinel.raw.dlx` and names the dead-letter headers, in the schema and both mirrors at once.
### 0009 · 2026-12-04 06:17Z · The gates leave the laptop
`ci/verify-workflow` @ `8c603d4` → [hourly record](progress/2026-12-04.md#s-0009-the-gates-leave-the-laptop)

> Every guard in this repo ran only on machines that had opted in, and one of them was not even
> executable. Security by honour system: robust right up until the first person who has not read
> the honour system.

**Intent.** Run `scripts/verify.sh` and the sensitive-data check on GitHub for every PR and every
push to `develop` and `main`, so branch protection can require them and PR #5 is checked once.

---

### 0008 · 2026-12-04 06:15Z · Three loops, one name each
`docs/detection-loops-and-gt-record` @ `8c603d4` → [hourly record](progress/2026-12-04.md#s-0008-three-loops-one-name-each)

> "Stage" already meant four things here. Naming the loops before anyone wrote `LoopInner` was the
> cheapest refactor this repository will ever get.

**Intent.** Name the inner, middle and outer detection loops once, spell them one way per language,
and gate it. Close the ground-truth exposure: retired, recorded, no history rewrite.

---

### 0007 · 2026-12-04 04:22Z · Two lines of history meet, and every review closes
`feat/logging` → `develop` @ `1c9eaf0` → [hourly record](progress/2026-12-04.md#s-0007-two-lines-of-history-meet-and-every-review-closes)

> The dataset tool needed six review rounds to stop leaking labels; the last bug was a file whose
> name, under Unicode normalisation, grew eighteen times longer than itself. Some inputs are not
> data so much as a dare.

**Intent.** Merge the logging, known-threat stub, pipeline P1, observability and dataset work into
`develop`, reconcile it with the parallel simulator line, and drive every open review to a
verdict before proposing the release PR.

### 0006 · 2026-12-04 03:35Z · The emitter gets a front door
`feat/simulator-entrypoint` @ `0e15db8` → [hourly record](progress/2026-12-04.md#s-0006-the-emitter-gets-a-front-door)

> The console script pointed at a module that did not exist, which is one way to keep a simulator
> from simulating. The first envelope then omitted `sentinelsourcetype`, so the pipeline would
> have rejected 108,000 beautifully formed events for the same reason.

**Intent.** Wire the day generators into `emitter/main.py`, make the envelope canonical, and put
the simulator behind `scripts/verify.sh` so "it runs" is a gate rather than a memory.

---

### 0005 · 2026-12-04 03:32Z · The spec pack goes home
`chore/untrack-synthetic-enterprise` @ `0e15db8` → [hourly record](progress/2026-12-04.md#s-0005-the-spec-pack-goes-home)

> `git rm --cached`: the polite way to tell a folder it can stay, just not in the photo.

**Intent.** Stop tracking `simulator/sentinel_synthetic_enterprise/` and keep it local only, by
owner decision, reversing the tracking choice in `44acf6d` for this folder alone.

---

### 0004 · 2026-12-04 03:10Z · The simulator learns to have a day
`feat/simulator-generators` @ `353c7d4` → [hourly record](progress/2026-12-04.md#s-0004-the-simulator-learns-to-have-a-day)

> The emitter could describe a person's day, but crashed the moment it tried to have one. A cache
> keyed on a Pydantic model is a very confident way to say "I have never run this".

**Intent.** Fold the last unmerged branch into develop: the human, service and background day
generators. Fix what stopped them running, prove them with a test, and retire the branch that
still carried restricted ground truth.

**Finding.** The branch's ground truth is also in the published history of `develop` and `main`.
Recorded in the hourly record; the history rewrite is left to the owner.

---

### 0003 · 2026-12-04 02:57Z · One develop, no forks in the timeline
`reconcile/develop-2026-12-04` @ `18bcc78` → [hourly record](progress/2026-12-04.md#s-0003-one-develop-no-forks-in-the-timeline)

> The repository had more alternate timelines than a comic-book reboot. We kept the one where the
> gates pass and the secrets stay ignored.

**Intent.** Reconcile the local develop line (7 ahead, 30 behind) with origin: keep the Clippy fix
and the security ignores, drop the superseded parallel workspace, merge the log, remove stale
worktrees, and push a green develop.

---

### 0002 · 2026-12-04 02:05Z · The map grew faster than the territory
`docs/hourly-progress-log` @ `18bcc78` → [hourly record](progress/2026-12-04.md#s-0002-the-map-grew-faster-than-the-territory)

> Thirty commits landed while the flight recorder was still doing pre-flight checks. The map says
> v2 now; the territory has already moved on to ATLAS and a detection cascade.

**Intent.** Rebase the log onto `origin/develop` and record what actually landed: canonical model
v2, the Rust normaliser, the Python workspace, ATLAS and the cascade plans. Then restate the
objectives against that reality instead of the v1 world entry 0001 described.

---

### 0001 · 2026-12-03 13:12Z · Cold boot: the repo grows a flight recorder
`docs/hourly-progress-log` @ `ff25050` → [hourly record](progress/2026-12-03.md#s-0001-cold-boot)

> Two agents walked into the same working tree. The index left first.

**Intent.** Give Sentinel a memory of its own construction: one hour, one entry, one honest
account of what we were trying to achieve and what actually happened. The code says *how*, the
ADRs say *why*; this says *where were we, and what does the next hour owe*.

**What it establishes.** `docs/EVENTS.md` is the index and the ritual; `docs/progress/` holds the
hourly detail; `docs/objectives.md` holds the evolving destination; `AGENTS.md` tells every future
session to start here. Git remains the source of truth for the diff — this is the commentary track.

**Why now.** The system under construction is aggressively observable. Its builders were not.
The first entry was written during a concurrent session in the shared checkout, which is either
irony or a requirements document.
