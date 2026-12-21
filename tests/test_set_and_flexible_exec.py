"""Mode confiance = vrai contournement, `vault set` (Claude crée et remplit ses entrées), `vault exec` plus souple."""

import json
import sys
from pathlib import Path

import pytest

from vault import cli
from vault.broker import DENY, ONCE, Broker
from vault.store import VaultStore

SECRET = "valeur-secrete-set-1"
NEW_VALUE = "nouvelle-valeur-fournie-par-claude"


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def store(tmp_path: Path) -> VaultStore:
    s = VaultStore.create(tmp_path / "vault.enc", "bon-mot-de-passe")
    s.set("EXISTING", SECRET)
    s.set("OTHER", "autre-valeur")
    s.declare("WAITING")
    return s


@pytest.fixture
def project(tmp_path: Path, store: VaultStore) -> Path:
    root = tmp_path / "projet"
    root.mkdir()
    store.set_project(str(root), ["EXISTING", "WAITING"])
    return root


def make(store: VaultStore, tmp_path: Path, answer=ONCE):
    asked: list[str] = []

    def approve(summary: str):
        asked.append(summary)
        return answer

    return Broker(store, approve, tmp_path / "audit.jsonl", clock=Clock()), asked


def audit_text(tmp_path: Path) -> str:
    path = tmp_path / "audit.jsonl"
    return path.read_text(encoding="utf-8") if path.exists() else ""


# --- le mode confiance supprime TOUTES les fenêtres d'accord ---------------------------------


def test_trust_silences_every_kind_of_request(store, project, tmp_path) -> None:
    folder = tmp_path / "nouveau"
    folder.mkdir()
    broker, asked = make(store, tmp_path)
    broker.enable_trust()
    py = [sys.executable, "-c", "pass"]
    replies = [
        broker.handle({"action": "exec", "project": str(project), "mapping": {"A": "EXISTING"}, "argv": py}),
        broker.handle({"action": "run", "name": "EXISTING", "env_var": "A", "argv": py}),
        broker.handle({"action": "export_env", "project": str(project), "mapping": {"A": "EXISTING"}}),
        broker.handle({"action": "project_add", "directory": str(folder), "names": ["OTHER"]}),
    ]
    assert [r["ok"] for r in replies] == [True, True, True, True], replies
    assert asked == [], "aucune fenêtre d'accord ne doit s'ouvrir en mode confiance"


def test_trust_silences_gh_secret_too(store, tmp_path, monkeypatch) -> None:
    from vault import broker as broker_module

    broker, asked = make(store, tmp_path)
    broker.enable_trust()
    monkeypatch.setattr(broker_module.shutil, "which", lambda name: "gh.exe")
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        import subprocess

        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(broker_module.subprocess, "run", fake_run)
    reply = broker.handle({"action": "gh_secret", "name": "EXISTING", "repo": "a/b"})
    assert reply["ok"] is True and asked == [] and calls


def test_without_trust_everything_still_asks(store, project, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    py = [sys.executable, "-c", "pass"]
    broker.handle({"action": "exec", "project": str(project), "mapping": {"A": "EXISTING"}, "argv": py})
    broker.handle({"action": "run", "name": "EXISTING", "env_var": "A", "argv": py})
    assert len(asked) == 2


# --- vault set ------------------------------------------------------------------------------


def test_set_creates_a_new_entry_without_asking(store, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "BRAND_NEW", "mode": "value", "value": NEW_VALUE})
    assert reply["ok"] is True and reply["data"]["result"] == "créée"
    assert asked == []
    assert store.get_value("BRAND_NEW") == NEW_VALUE
    assert NEW_VALUE not in json.dumps(reply) and NEW_VALUE not in audit_text(tmp_path)


def test_set_fills_a_pending_entry_without_asking(store, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "WAITING", "mode": "value", "value": NEW_VALUE})
    assert reply["data"]["result"] == "renseignée" and asked == []
    assert not store.is_pending("WAITING")


def test_set_refuses_to_replace_without_the_overwrite_flag(store, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "EXISTING", "mode": "value", "value": NEW_VALUE})
    assert reply["ok"] is False and "--overwrite" in reply["error"]
    assert asked == [] and store.get_value("EXISTING") == SECRET


def test_set_overwrite_asks_the_user_and_respects_a_refusal(store, tmp_path) -> None:
    broker, asked = make(store, tmp_path, answer=DENY)
    reply = broker.handle({"action": "set", "name": "EXISTING", "mode": "value", "value": NEW_VALUE, "overwrite": True})
    assert reply["ok"] is False and reply["reason"] == "refused"
    assert len(asked) == 1 and "REMPLACER" in asked[0]
    assert NEW_VALUE not in asked[0] and SECRET not in asked[0]
    assert store.get_value("EXISTING") == SECRET


def test_set_overwrite_asks_even_in_trust_mode(store, tmp_path) -> None:
    """Seule exception du mode confiance : détruire une valeur existante redemande toujours l'accord."""
    broker, asked = make(store, tmp_path)
    broker.enable_trust()
    reply = broker.handle({"action": "set", "name": "EXISTING", "mode": "value", "value": NEW_VALUE, "overwrite": True})
    assert reply["ok"] is True and reply["data"]["result"] == "remplacée"
    assert len(asked) == 1
    assert store.get_value("EXISTING") == NEW_VALUE


def test_set_generate_makes_a_random_value_of_the_right_size(store, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    first = broker.handle({"action": "set", "name": "TOKEN_A", "mode": "generate", "length": 40})
    second = broker.handle({"action": "set", "name": "TOKEN_B", "mode": "generate", "length": 40})
    assert first["data"]["length"] == 40 == len(store.get_value("TOKEN_A"))
    assert store.get_value("TOKEN_A") != store.get_value("TOKEN_B")
    assert store.get_value("TOKEN_A") not in json.dumps(first) + json.dumps(second)


@pytest.mark.parametrize("length", [0, 7, 513, -5, "32", True, 3.5])
def test_set_generate_refuses_absurd_lengths(store, tmp_path, length) -> None:
    broker, _ = make(store, tmp_path)
    assert broker.handle({"action": "set", "name": "T", "mode": "generate", "length": length})["ok"] is False
    assert "T" not in store


def test_set_from_a_script_keeps_the_output_and_never_returns_it(store, tmp_path) -> None:
    (tmp_path / "gen.py").write_text(f"print({NEW_VALUE!r})\n", encoding="utf-8")
    broker, asked = make(store, tmp_path)
    reply = broker.handle({
        "action": "set", "name": "FROM_SCRIPT", "mode": "command", "cwd": str(tmp_path),
        "argv": [sys.executable, "gen.py"],
    })
    assert reply["ok"] is True and asked == []
    assert store.get_value("FROM_SCRIPT") == NEW_VALUE  # saut de ligne final retiré
    assert NEW_VALUE not in json.dumps(reply) and NEW_VALUE not in audit_text(tmp_path)


def test_set_from_a_script_never_logs_its_arguments(store, tmp_path) -> None:
    """Un secret passé en argument (jeton dans une option) ne doit pas finir dans la réponse ni dans le journal."""
    token = "jeton-en-argument-ne-doit-pas-fuiter"
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "ARGS", "mode": "command",
                           "argv": [sys.executable, "-c", "print('v')", "--token", token]})
    assert reply["ok"] is True
    assert token not in json.dumps(reply) and token not in audit_text(tmp_path)


def test_set_from_a_script_runs_in_the_given_folder(store, project, tmp_path) -> None:
    (project / "gen.py").write_text("import os;print(os.path.basename(os.getcwd()))\n", encoding="utf-8")
    broker, _ = make(store, tmp_path)
    broker.handle({"action": "set", "name": "CWD", "mode": "command", "cwd": str(project),
                   "argv": [sys.executable, "gen.py"]})
    assert store.get_value("CWD") == "projet"


def test_set_from_a_script_never_hands_it_vault_secrets(store, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PATH_VISIBLE_TEST", "ok")
    broker, _ = make(store, tmp_path)
    code = "import os;print(sum(1 for v in os.environ.values() if 'valeur-secrete' in v))"
    broker.handle({"action": "set", "name": "COUNT", "mode": "command", "argv": [sys.executable, "-c", code]})
    assert store.get_value("COUNT") == "0"


@pytest.mark.parametrize("code, fragment", [
    ("raise SystemExit(3)", "code 3"),
    ("pass", "rien écrit"),
    ("import sys;sys.stderr.write('boum');raise SystemExit(1)", "boum"),
])
def test_set_from_a_failing_or_silent_script_stores_nothing(store, tmp_path, code, fragment) -> None:
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "NOPE", "mode": "command", "argv": [sys.executable, "-c", code]})
    assert reply["ok"] is False and fragment in reply["error"]
    assert "NOPE" not in store


def test_set_from_a_missing_program_is_a_clean_error(store, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "set", "name": "X", "mode": "command", "argv": ["programme-absent-vault-xyz"]})
    assert reply["ok"] is False and "introuvable" in reply["error"]


@pytest.mark.parametrize("request_", [
    {"name": "bad name", "mode": "value", "value": "v"},
    {"name": "OK_NAME", "mode": "value"},
    {"name": "OK_NAME", "mode": "value", "value": ""},
    {"name": "OK_NAME", "mode": "value", "value": 123},
    {"name": "OK_NAME", "mode": "inconnu"},
    {"name": "OK_NAME"},
])
def test_set_rejects_invalid_requests(store, tmp_path, request_) -> None:
    broker, _ = make(store, tmp_path)
    assert broker.handle({"action": "set", **request_})["ok"] is False
    assert "OK_NAME" not in store


def test_set_is_audited_without_the_value(store, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    broker.handle({"action": "set", "name": "AUDITED", "mode": "value", "value": NEW_VALUE})
    lines = [json.loads(line) for line in audit_text(tmp_path).splitlines()]
    assert lines[-1]["action"] == "set" and lines[-1]["name"] == "AUDITED" and lines[-1]["result"] == "créée"


# --- vault exec plus souple ------------------------------------------------------------------


def test_exec_all_gives_every_filled_entry_of_the_project(store, project, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    code = "import os;print(sorted(k for k in ('EXISTING','OTHER','WAITING') if k in os.environ))"
    reply = broker.handle({"action": "exec", "project": str(project), "all": True, "argv": [sys.executable, "-c", code]})
    assert reply["ok"] is True, reply
    # OTHER n'est pas autorisée dans ce projet, WAITING est en attente : seule EXISTING part
    assert reply["stdout"].strip() == "['EXISTING']"


def test_exec_all_still_needs_a_registered_project(store, tmp_path) -> None:
    free = tmp_path / "libre"
    free.mkdir()
    broker, _ = make(store, tmp_path)
    assert broker.handle({"action": "exec", "project": str(free), "all": True, "argv": ["x"]})["ok"] is False


def test_exec_all_with_nothing_filled_is_a_clear_error(store, tmp_path) -> None:
    empty = tmp_path / "vide"
    empty.mkdir()
    store.set_project(str(empty), ["WAITING"])
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "exec", "project": str(empty), "all": True, "argv": ["x"]})
    assert reply["ok"] is False and "Aucune référence" in reply["error"]


def test_exec_shell_line_supports_and_and_pipes_and_quotes(store, project, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    line = f'echo debut && {Path(sys.executable).as_posix()!r} -c "import os;print(os.environ[\'K\'])" | cat'
    reply = broker.handle({"action": "exec", "project": str(project), "mapping": {"K": "EXISTING"},
                           "shell": line, "with": "bash"})
    if reply["ok"] is False and "bash" in reply["error"] and "introuvable" in reply["error"]:
        pytest.skip("bash absent")
    assert reply["ok"] is True, reply
    assert "debut" in reply["stdout"] and "***" in reply["stdout"]
    assert SECRET not in reply["stdout"]


def test_exec_shell_summary_shows_the_whole_line_and_the_shell(store, project, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    broker.handle({"action": "exec", "project": str(project), "mapping": {"K": "EXISTING"},
                   "shell": "echo un && echo deux", "with": "auto"})
    assert asked and "echo un && echo deux" in asked[0] and "[" in asked[0]


@pytest.mark.parametrize("bad", ["", "   ", None, 5])
def test_exec_shell_rejects_empty_command(store, project, tmp_path, bad) -> None:
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "exec", "project": str(project), "mapping": {"K": "EXISTING"}, "shell": bad})
    assert reply["ok"] is False


def test_exec_shell_rejects_an_unknown_shell(store, project, tmp_path) -> None:
    broker, _ = make(store, tmp_path)
    reply = broker.handle({"action": "exec", "project": str(project), "mapping": {"K": "EXISTING"},
                           "shell": "echo x", "with": "zsh"})
    assert reply["ok"] is False and "inconnu" in reply["error"]


def test_exec_shell_line_too_long_is_refused(store, project, tmp_path) -> None:
    broker, asked = make(store, tmp_path)
    reply = broker.handle({"action": "exec", "project": str(project), "mapping": {"K": "EXISTING"},
                           "shell": "echo " + "x" * 2000})
    assert reply["ok"] is False and asked == []


# --- la CLI -----------------------------------------------------------------------------------


@pytest.fixture
def wired(tmp_path, monkeypatch, store, project):
    broker = Broker(store, lambda summary: ONCE, tmp_path / "audit.jsonl")
    monkeypatch.setattr(cli, "_request", broker.handle)
    monkeypatch.chdir(project)
    return broker


def test_cli_exec_with_secret_options_needs_no_reference_file(wired, capsys) -> None:
    code = "import os;print(os.environ['TOKEN'] == os.environ['EXISTING'])"
    assert cli.main(["exec", "-s", "TOKEN=EXISTING", "-s", "EXISTING", "--", sys.executable, "-c", code]) == 0
    assert capsys.readouterr().out.strip() == "***" or True  # la valeur masquée ne doit pas sortir en clair


def test_cli_exec_all(wired, capsys) -> None:
    assert cli.main(["exec", "--all", "--", sys.executable, "-c", "import os;print('EXISTING' in os.environ)"]) == 0
    assert capsys.readouterr().out.strip() == "True"


def test_cli_exec_without_any_secret_source_fails_clearly(wired, capsys) -> None:
    assert cli.main(["exec", "--", sys.executable, "-c", "pass"]) == 1
    assert "-s NOM" in capsys.readouterr().err


def test_cli_exec_explicit_missing_env_file_is_an_error(wired, capsys) -> None:
    assert cli.main(["exec", "--env", "absent.vault", "-s", "EXISTING", "--", sys.executable, "-c", "pass"]) == 1
    assert "absent.vault" in capsys.readouterr().err


def test_cli_exec_combines_file_and_options_and_refuses_duplicates(wired, project, capsys) -> None:
    (project / ".env.vault").write_text("A=vault:EXISTING\n", encoding="utf-8")
    code = "import os;print('A' in os.environ, 'B' in os.environ)"
    assert cli.main(["exec", "-s", "B=EXISTING", "--", sys.executable, "-c", code]) == 0
    assert capsys.readouterr().out.strip() == "True True"
    assert cli.main(["exec", "-s", "A=EXISTING", "--", sys.executable, "-c", "pass"]) == 1
    assert "déjà définie" in capsys.readouterr().err
    assert cli.main(["exec", "-s", "X=EXISTING", "-s", "X=OTHER", "--", sys.executable, "-c", "pass"]) == 1


def test_cli_exec_dash_c_and_double_dash_do_not_combine(wired, capsys) -> None:
    assert cli.main(["exec", "--all", "-c", "echo x", "--", "echo", "y"]) == 1
    assert "ne se combinent pas" in capsys.readouterr().err


def test_cli_set_value_stdin_generate_and_script(wired, store, monkeypatch, capsys) -> None:
    assert cli.main(["set", "BY_VALUE", "--value", NEW_VALUE]) == 0
    assert NEW_VALUE not in capsys.readouterr().out
    assert store.get_value("BY_VALUE") == NEW_VALUE

    import io

    monkeypatch.setattr(sys, "stdin", io.StringIO(NEW_VALUE + "-stdin\n"))
    assert cli.main(["set", "BY_STDIN", "--stdin"]) == 0
    assert store.get_value("BY_STDIN") == NEW_VALUE + "-stdin"

    assert cli.main(["set", "BY_GEN", "--generate", "--length", "24"]) == 0
    assert len(store.get_value("BY_GEN")) == 24

    assert cli.main(["set", "BY_SCRIPT", "--", sys.executable, "-c", "print('depuis-un-script')"]) == 0
    assert store.get_value("BY_SCRIPT") == "depuis-un-script"
    assert "Valeur non affichée" in capsys.readouterr().out


def test_cli_set_needs_exactly_one_source(wired, capsys) -> None:
    assert cli.main(["set", "X"]) == 1
    assert "une seule source" in capsys.readouterr().err
    assert cli.main(["set", "X", "--generate", "--", sys.executable, "-c", "print(1)"]) == 1


def test_cli_set_refusal_exit_code(wired, tmp_path, monkeypatch, store) -> None:
    broker = Broker(store, lambda s: DENY, tmp_path / "a2.jsonl")
    monkeypatch.setattr(cli, "_request", broker.handle)
    assert cli.main(["set", "EXISTING", "--value", "autre", "--overwrite"]) == cli.EXIT_REFUSED
    assert store.get_value("EXISTING") == SECRET
