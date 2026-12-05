"""guard-main.sh: main changes only through a human-approved PR; develop is never rewritten.

Each case pipes a PreToolUse payload into the hook, as Claude Code does, against throwaway
repositories: a checkout on main, a worktree on a feature branch, one on develop, and one with a
detached HEAD.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parents[3] / ".claude" / "hooks" / "guard-main.sh"
BLOCKED, ALLOWED = 2, 0


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture(scope="module")
def repos(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("guard")
    main = root / "main"
    main.mkdir()
    _git(main, "init", "-q", "-b", "main")
    _git(
        main,
        *("-c", "user.name=t", "-c", "user.email=t@example.com"),
        *("commit", "-q", "--allow-empty", "-m", "root"),
    )
    _git(main, "branch", "develop")
    feature, detached, dev = root / "feature", root / "detached", root / "dev"
    _git(main, "worktree", "add", "-q", "-b", "feat/x", str(feature))
    _git(main, "worktree", "add", "-q", "--detach", str(detached))
    _git(main, "worktree", "add", "-q", str(dev), "develop")
    return {"main": main, "feature": feature, "detached": detached, "dev": dev}


def _run(command: str, cwd: Path) -> int:
    payload = json.dumps({"tool_input": {"command": command}, "cwd": str(cwd)})
    done = subprocess.run(  # noqa: S603
        ["bash", str(HOOK)],  # noqa: S607
        input=payload,
        text=True,
        capture_output=True,
        check=False,
    )
    return done.returncode


@pytest.mark.parametrize(
    ("where", "command", "expected"),
    [
        # main is protected wherever the command is aimed.
        ("main", "git commit -m x", BLOCKED),
        ("main", "git merge develop", BLOCKED),
        ("main", "git push", BLOCKED),
        ("feature", "git push origin HEAD:main", BLOCKED),
        ("feature", "git push origin feat/x:refs/heads/main", BLOCKED),
        ("feature", "git checkout main && git merge feat/x", BLOCKED),
        ("feature", "git -C {main} commit -m x", BLOCKED),
        ("feature", "cd {main} && git commit -m x", BLOCKED),
        # develop and main are never force-pushed or deleted.
        ("feature", "git push --force origin develop", BLOCKED),
        ("feature", "git push -f origin main", BLOCKED),
        ("dev", "git push -f", BLOCKED),
        ("feature", "git push origin --delete develop", BLOCKED),
        ("feature", "git push origin :develop", BLOCKED),
        # Feature work is judged by its own worktree, not the shared checkout's branch.
        ("main", "git -C {feature} commit -m x", ALLOWED),
        ("main", "cd {feature} && git commit -m x", ALLOWED),
        ("main", "git -C {detached} merge --no-ff feat/x", ALLOWED),
        ("main", "git -C {detached} rebase origin/develop", ALLOWED),
        ("main", "cd {detached} && git commit -m x", ALLOWED),
        ("feature", "git commit -m x", ALLOWED),
        ("detached", "git rebase --continue", ALLOWED),
        ("feature", "git push origin feat/x", ALLOWED),
        ("feature", "git push -q origin HEAD:develop", ALLOWED),
        # Another command on the same line does not change what the push does.
        (
            "feature",
            "git push origin --delete feat/old && git branch -vv | grep -w develop",
            ALLOWED,
        ),
        ("feature", "git push --force-with-lease origin feat/x; git log develop", ALLOWED),
        ("feature", "git -c user.name=t -C {main} commit -m x", BLOCKED),
        ("feature", "git -C {main} -c user.name=t merge feat/x", BLOCKED),
        ("feature", "git -C {feature} commit -m x && git -C {main} reset --hard", BLOCKED),
        ("main", "git pull", BLOCKED),
        ("feature", "git push origin +develop", BLOCKED),
        ("feature", "git push origin feat/x:main", BLOCKED),
        ("dev", "git push --force-with-lease", BLOCKED),
        ("main", "git -c user.name=t -C {feature} commit -m x", ALLOWED),
        ("dev", "git commit -m x", ALLOWED),
        ("dev", "git push origin develop", ALLOWED),
        # An unreadable target falls back to the working directory, never to "allowed".
        ("main", "git -C $W commit -m x", BLOCKED),
        ("feature", "git -C {main}/missing commit -m x", ALLOWED),
        ("main", "git -C {main}/missing commit -m x", BLOCKED),
    ],
)
def test_guard(repos: dict[str, Path], where: str, command: str, expected: int) -> None:
    command = command.format(**{k: str(v) for k, v in repos.items()})
    assert _run(command, repos[where]) == expected, command


def test_non_git_commands_pass(repos: dict[str, Path]) -> None:
    assert _run("ls -la && echo main", repos["main"]) == ALLOWED
