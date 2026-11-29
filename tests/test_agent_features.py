"""Fonctions pour les agents : status, codes de sortie distincts, log, worktrees Git, --version."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vault import __version__, cli
from vault.broker import DENY, ONCE, Broker
from vault.ipc import ServerUnavailable
from vault.store import VaultStore

SECRET = "valeur-secrete-agents"


@pytest.fixture
def store(tmp_path: Path) -> VaultStore:
    s = VaultStore.create(tmp_path / "vault.enc", "bon-mot-de-passe")
    s.set("KEY", SECRET)
    return s


@pytest.fixture
def project(tmp_path: Path, store: VaultStore) -> Path:
    root = tmp_path / "projet"
    root.mkdir()
    store.set_project(str(root), ["KEY"])
    (root / ".env.vault").write_text("K=vault:KEY\n", encoding="utf-8")
    return root


def wire(monkeypatch, store: VaultStore, tmp_path: Path, answer=ONCE) -> Broker:
    broker = Broker(store, lambda summary: answer, tmp_path / "audit.jsonl")
    monkeypatch.setattr(cli, "_request", broker.handle)
    return broker


# --- codes de sortie -------------------------------------------------------------------


def test_refused_exits_3(monkeypatch, store, project, tmp_path) -> None:
    wire(monkeypatch, store, tmp_path, answer=DENY)
    monkeypatch.chdir(project)
    assert cli.main(["exec", "--", sys.executable, "-c", "pass"]) == cli.EXIT_REFUSED


def test_unknown_project_exits_1(monkeypatch, store, tmp_path) -> None:
    wire(monkeypatch, store, tmp_path)
    free = tmp_path / "libre"
    free.mkdir()
    (free / ".env.vault").write_text("K=vault:KEY\n", encoding="utf-8")
    monkeypatch.chdir(free)
    assert cli.main(["exec", "--", sys.executable, "-c", "pass"]) == cli.EXIT_ERROR


def test_missing_program_exits_6(monkeypatch, store, project, tmp_path) -> None:
    wire(monkeypatch, store, tmp_path)
    monkeypatch.chdir(project)
    assert cli.main(["exec", "--", "programme-absent-vault-xyz"]) == cli.EXIT_LAUNCH


def test_command_timeout_exits_5(monkeypatch, store, project, tmp_path) -> None:
    from vault import broker as broker_module

    def too_slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="x", timeout=1)

    wire(monkeypatch, store, tmp_path)
    monkeypatch.setattr(broker_module.subprocess, "run", too_slow)
    monkeypatch.chdir(project)
    assert cli.main(["exec", "--", sys.executable, "-c", "pass"]) == cli.EXIT_TIMEOUT


def test_command_own_exit_code_is_kept(monkeypatch, store, project, tmp_path) -> None:
    wire(monkeypatch, store, tmp_path)
    monkeypatch.chdir(project)
    assert cli.main(["exec", "--", sys.executable, "-c", "raise SystemExit(42)"]) == 42


def test_locked_exits_2(monkeypatch) -> None:
    monkeypatch.setattr(cli, "_request", lambda payload: {"ok": False, "error": "Coffre verrouillé", "reason": "locked"})
    assert cli.main(["list"]) == cli.EXIT_UNAVAILABLE


def test_closed_and_no_reply_exit_2_and_4(monkeypatch) -> None:
    def closed(payload):
        raise ServerUnavailable("fermée")

    def silent(payload):
        raise ServerUnavailable("pas de réponse", "no_reply")

    monkeypatch.setattr(cli, "_request", closed)
    assert cli.main(["list"]) == cli.EXIT_UNAVAILABLE
    monkeypatch.setattr(cli, "_request", silent)
    assert cli.main(["list"]) == cli.EXIT_NO_REPLY


def test_exit_codes_are_distinct() -> None:
    codes = [cli.EXIT_ERROR, cli.EXIT_UNAVAILABLE, cli.EXIT_REFUSED, cli.EXIT_NO_REPLY, cli.EXIT_TIMEOUT, cli.EXIT_LAUNCH]
    assert len(set(codes)) == len(codes) and 0 not in codes


# --- status ----------------------------------------------------------------------------


def test_status_unlocked_shows_trust(monkeypatch, store, tmp_path, capsys) -> None:
    broker = wire(monkeypatch, store, tmp_path)
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "déverrouillé" in out and "inactif" in out and __version__ in out
    broker.enable_trust()
    cli.main(["status"])
    trusted = capsys.readouterr().out
    assert "Mode confiance : actif, encore" in trusted and ("59 min" in trusted or "60 min" in trusted)


def test_status_never_asks_and_never_logs(monkeypatch, store, tmp_path) -> None:
    asked: list[str] = []
    broker = Broker(store, lambda s: asked.append(s) or ONCE, tmp_path / "audit.jsonl")
    monkeypatch.setattr(cli, "_request", broker.handle)
    cli.main(["status"])
    assert asked == []
    assert not (tmp_path / "audit.jsonl").exists()


def test_status_closed_and_locked(monkeypatch, capsys) -> None:
    def closed(payload):
        raise ServerUnavailable("fermée")

    monkeypatch.setattr(cli, "_request", closed)
    assert cli.main(["status"]) == cli.EXIT_UNAVAILABLE
    assert "fermée" in capsys.readouterr().out
    monkeypatch.setattr(cli, "_request", lambda p: {"ok": False, "error": "x", "reason": "locked"})
    assert cli.main(["status"]) == cli.EXIT_UNAVAILABLE
    assert "verrouillé" in capsys.readouterr().out


# --- log -------------------------------------------------------------------------------


def test_log_shows_last_requests_without_values(monkeypatch, store, project, tmp_path, capsys) -> None:
    monkeypatch.setenv("VAULT_HOME", str(tmp_path))  # audit_file() pointe vers tmp_path/audit.jsonl
    wire(monkeypatch, store, tmp_path)
    monkeypatch.chdir(project)
    cli.main(["exec", "--", sys.executable, "-c", "import os;print(os.environ['K'])"])
    capsys.readouterr()
    assert cli.main(["log", "--last", "5"]) == 0
    out = capsys.readouterr().out
    assert "exec" in out and "KEY" in out and "ok" in out
    assert SECRET not in out


def test_log_empty(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setenv("VAULT_HOME", str(tmp_path / "vide"))
    assert cli.main(["log"]) == 0
    assert "vide" in capsys.readouterr().out


def test_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(["--version"])
    assert raised.value.code == 0
    assert __version__ in capsys.readouterr().out


# --- worktrees Git ---------------------------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git absent")


def git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def repo_with_worktree(tmp_path: Path, store: VaultStore, project: Path) -> Path:
    git("init", "-q", cwd=project)
    git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "init", cwd=project)
    worktree = tmp_path / "ailleurs" / "wt_agent"
    git("worktree", "add", "-q", str(worktree), cwd=project)
    return worktree


@needs_git
def test_worktree_uses_its_repository_project(store, project, repo_with_worktree, tmp_path) -> None:
    asked: list[str] = []
    broker = Broker(store, lambda s: asked.append(s) or ONCE, tmp_path / "audit.jsonl")
    reply = broker.handle(
        {
            "action": "exec",
            "project": str(repo_with_worktree),
            "mapping": {"K": "KEY"},
            "argv": [sys.executable, "-c", "import os;print(os.getcwd());print(os.environ['K'])"],
        }
    )
    assert reply["ok"] is True, reply
    lines = reply["stdout"].strip().splitlines()
    assert Path(lines[0]).resolve() == repo_with_worktree.resolve()  # tourne dans le worktree
    assert lines[1] == "***"
    assert "worktree" in asked[0]  # l'utilisateur voit que ça passe par un worktree


@needs_git
def test_worktree_never_gets_more_than_its_project(store, project, repo_with_worktree, tmp_path) -> None:
    store.set("OTHER", "autre")
    broker = Broker(store, lambda s: ONCE, tmp_path / "audit.jsonl")
    reply = broker.handle(
        {"action": "exec", "project": str(repo_with_worktree), "mapping": {"O": "OTHER"}, "argv": ["x"]}
    )
    assert reply["ok"] is False
    assert "autorisée" in reply["error"]


@needs_git
def test_export_from_worktree_writes_inside_the_worktree(store, project, repo_with_worktree, tmp_path) -> None:
    broker = Broker(store, lambda s: ONCE, tmp_path / "audit.jsonl")
    reply = broker.handle({"action": "export_env", "project": str(repo_with_worktree)})
    assert reply["ok"] is True, reply
    assert (repo_with_worktree / ".env").exists()
    assert not (project / ".env").exists()


@needs_git
def test_unregistered_repository_is_still_refused(store, tmp_path) -> None:
    other = tmp_path / "autre_depot"
    other.mkdir()
    git("init", "-q", cwd=other)
    broker = Broker(store, lambda s: ONCE, tmp_path / "audit.jsonl")
    reply = broker.handle({"action": "exec", "project": str(other), "mapping": {"K": "KEY"}, "argv": ["x"]})
    assert reply["ok"] is False
    assert "dépôt Git" in reply["error"]


def test_status_reply_is_json_serializable(store, tmp_path) -> None:
    reply = Broker(store, lambda s: ONCE, tmp_path / "a.jsonl").handle({"action": "status"})
    json.dumps(reply)
    assert reply["data"]["unlocked"] is True
