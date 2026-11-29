"""Dossier de travail, entrée standard, attente sans figer l'interface, délais CLI/application cohérents.

Reproduit les échecs vus dans le journal d'audit : « lancement impossible » sur `.venv/Scripts/python.exe`
(chemin relatif cherché dans le dossier de l'application) et « délai dépassé » côté CLI à 130 s.
"""

import os
import sys
from pathlib import Path

import pytest

from vault.broker import ONCE, RUN_TIMEOUT_SECONDS, Broker
from vault.ipc import CLIENT_REPLY_MS
from vault.store import VaultStore


@pytest.fixture
def store(tmp_path: Path) -> VaultStore:
    s = VaultStore.create(tmp_path / "vault.enc", "bon-mot-de-passe")
    s.set("KEY", "valeur-secrete-1")
    return s


@pytest.fixture
def project(tmp_path: Path, store: VaultStore) -> Path:
    root = tmp_path / "projet"
    root.mkdir()
    store.set_project(str(root), ["KEY"])
    return root


def make(store: VaultStore, tmp_path: Path, idle=None) -> Broker:
    return Broker(store, lambda summary: ONCE, tmp_path / "audit.jsonl", idle=idle)


def exec_request(project: Path, argv: list[str]) -> dict:
    return {"action": "exec", "project": str(project), "mapping": {"K": "KEY"}, "argv": argv}


def test_exec_runs_in_the_project_folder(store, project, tmp_path) -> None:
    reply = make(store, tmp_path).handle(exec_request(project, [sys.executable, "-c", "import os;print(os.getcwd())"]))
    assert reply["ok"] is True, reply
    assert os.path.normcase(reply["stdout"].strip()) == os.path.normcase(str(project))


def test_relative_program_path_starts_from_the_project(store, project, tmp_path) -> None:
    try:
        relative = os.path.relpath(sys.executable, project)
    except ValueError:
        pytest.skip("Python et le dossier temporaire sont sur deux disques différents")
    assert not os.path.isabs(relative)
    reply = make(store, tmp_path).handle(exec_request(project, [relative, "-c", "print('ok')"]))
    assert reply["ok"] is True, reply
    assert reply["stdout"].strip() == "ok"


def test_relative_file_argument_is_read_from_the_project(store, project, tmp_path) -> None:
    (project / "script.py").write_text("import os;print(os.environ['K'] == 'valeur-secrete-1')\n", encoding="utf-8")
    reply = make(store, tmp_path).handle(exec_request(project, [sys.executable, "script.py"]))
    assert reply["ok"] is True, reply
    assert reply["stdout"].strip() == "True"


def test_command_waiting_for_input_gets_end_of_file(store, project, tmp_path) -> None:
    code = "import sys;print(repr(sys.stdin.read()))"
    reply = make(store, tmp_path).handle(exec_request(project, [sys.executable, "-c", code]))
    assert reply["ok"] is True, reply
    assert reply["stdout"].strip() == "''"


def test_missing_program_gives_a_clear_message(store, project, tmp_path) -> None:
    reply = make(store, tmp_path).handle(exec_request(project, ["outil-absent-vault-test", "-V"]))
    assert reply["ok"] is False
    assert "introuvable" in reply["error"]
    assert "valeur-secrete-1" not in reply["error"]


def test_interface_keeps_running_while_the_command_runs(store, project, tmp_path) -> None:
    calls: list[int] = []
    broker = make(store, tmp_path, idle=lambda: calls.append(1))
    reply = broker.handle(exec_request(project, [sys.executable, "-c", "import time;time.sleep(0.5)"]))
    assert reply["ok"] is True, reply
    assert len(calls) >= 3  # appelé plusieurs fois pendant l'attente


def test_errors_inside_the_worker_reach_the_caller(store, project, tmp_path) -> None:
    broker = make(store, tmp_path, idle=lambda: None)
    reply = broker.handle(exec_request(project, ["programme-qui-nexiste-pas-123"]))
    assert reply["ok"] is False
    assert "introuvable" in reply["error"]


def test_run_uses_the_folder_sent_by_the_cli(store, project, tmp_path) -> None:
    reply = make(store, tmp_path).handle(
        {
            "action": "run",
            "name": "KEY",
            "env_var": "K",
            "argv": [sys.executable, "-c", "import os;print(os.getcwd())"],
            "cwd": str(project),
        }
    )
    assert reply["ok"] is True, reply
    assert os.path.normcase(reply["stdout"].strip()) == os.path.normcase(str(project))


def test_run_refuses_a_missing_folder(store, tmp_path) -> None:
    reply = make(store, tmp_path).handle(
        {"action": "run", "name": "KEY", "env_var": "K", "argv": ["python"], "cwd": str(tmp_path / "absent")}
    )
    assert reply["ok"] is False


def test_cli_waits_longer_than_approval_plus_command() -> None:
    assert CLIENT_REPLY_MS > (60 + RUN_TIMEOUT_SECONDS) * 1000


def test_cli_writes_utf8_into_a_pipe(tmp_path) -> None:
    """Git Bash lit la sortie par un tube : les accents doivent arriver en UTF-8, pas en cp1252."""
    import subprocess

    env = {k: v for k, v in os.environ.items() if k != "PYTHONIOENCODING"}
    env.update({"LOGNAME": "vault-absent-test", "USERNAME": "vault-absent-test", "PYTHONUTF8": "0"})
    code = "import sys;from vault.cli import main;sys.exit(main(['list']))"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env, timeout=60)
    assert done.returncode == 2  # application fermée
    assert "verrouillé" in done.stderr.decode("utf-8")


def test_command_never_inherits_an_open_stdin(store, project, tmp_path, monkeypatch) -> None:
    """Le lanceur a une entrée qui ne se ferme jamais (comme une application ou un agent) : la commande ne doit
    pas rester bloquée dessus. Sans DEVNULL, elle attendrait jusqu'au délai maximal."""
    from vault import broker as broker_module

    monkeypatch.setattr(broker_module, "RUN_TIMEOUT_SECONDS", 8)
    read_end, write_end = os.pipe()
    saved = os.dup(0)
    try:
        os.dup2(read_end, 0)  # l'entrée standard devient un tube ouvert, jamais fermé
        code = "import sys;print(repr(sys.stdin.read()))"
        reply = make(store, tmp_path).handle(exec_request(project, [sys.executable, "-c", code]))
    finally:
        os.dup2(saved, 0)
        for fd in (saved, read_end, write_end):
            os.close(fd)
    assert reply["ok"] is True, reply
    assert reply["stdout"].strip() == "''"
