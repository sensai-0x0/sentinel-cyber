"""The one entry point: `check` reveals no label material; `emit` says it is not built."""

from __future__ import annotations

import pytest

from emitter import config, main

SEED = 0x5EED_0000_0000_0003  # test-only; labels nothing that is evaluated


def test_check_passes_and_reveals_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(config.SEED_ENV, str(SEED))
    assert main.main(["check"]) == 0
    out, err = capsys.readouterr()
    assert out.startswith("ok: ")
    assert str(SEED) not in out + err
    assert "198.51.100." not in out + err


def test_check_without_seed_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(config.SEED_ENV, raising=False)
    assert main.main(["check"]) == 1
    assert config.SEED_ENV in capsys.readouterr().err


def test_emit_is_not_built_and_says_so(capsys: pytest.CaptureFixture[str]) -> None:
    assert main.main(["emit"]) == main.NOT_BUILT
    assert "not built yet" in capsys.readouterr().err
