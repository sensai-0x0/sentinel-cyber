# .agents/: tool-agnostic agent configuration

Single source of truth for instructions that every coding agent follows, whichever tool runs it.

| Path | What | Who reads it |
|---|---|---|
| `../AGENTS.md` | Project guide: mission, topology, invariants, workflow | All tools (AGENTS.md convention) |
| `<area>/AGENTS.md` | Area guides; the nearest one to the edited file wins | All tools |
| `rules/*.md` | Canonical rules. The YAML front matter `paths:` says which files a rule governs | All tools; Claude Code via the `.claude/rules/` symlinks |

Tool-specific layers sit on top and never restate these rules:
- **Claude Code**: `CLAUDE.md` files import the matching `AGENTS.md`; `.claude/` holds subagents,
  skills, hooks and permissions.
- **Other tools**: read `AGENTS.md` natively; point them at `.agents/rules/` if they support rule files.

To change a rule, edit `.agents/rules/<name>.md`. To add a rule, create it here and add a symlink
in `.claude/rules/`.
