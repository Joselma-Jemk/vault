"""Courtier : exécute les demandes de la CLI, après approbation humaine.

Ce module ne dépend pas de Qt : l'approbation est une fonction injectée,
ce qui permet de tester toute la logique sans interface graphique.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vault import __version__, audit
from vault.store import VaultError, VaultStore, normalize_dir, validate_name

# Réponses possibles de l'approbation.
DENY = "refuse"
ONCE = "une_fois"
SESSION = "temporaire"

TEMP_GRANT_SECONDS = 600  # « autoriser 10 min » : la même commande ne redemande pas pendant ce temps
TRUST_SECONDS = 3600  # mode confiance : 1 h, activé seulement depuis l'interface, jamais par Claude
TRUST_LABEL = "confiance"
# Actions couvertes par le mode confiance : toutes celles qui ouvrent une fenêtre d'accord, sauf le remplacement
# d'une valeur existante (« set_overwrite »), qui détruit une valeur de l'utilisateur et redemande toujours.
TRUST_ACTIONS = frozenset({"exec", "export_env", "project_add", "run", "gh_secret"})
MAX_CONSECUTIVE_REFUSALS = 5  # après 5 refus d'affilée, les demandes sont refusées sans être affichées
REFUSAL_COOLDOWN_SECONDS = 120

# Reçoit un résumé lisible, renvoie DENY, ONCE ou SESSION (True est accepté comme ONCE).
ApproveFn = Callable[[str], Any]

REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
RUN_TIMEOUT_SECONDS = 300
# Une commande trop longue peut cacher une partie de ce que l'utilisateur approuve : elle est refusée.
MAX_COMMAND_LENGTH = 1500
MAX_MAPPINGS = 64
MASK = "***"
REFUSED_MESSAGE = "Refusé par l'utilisateur"


class Broker:
    def __init__(
        self,
        store: VaultStore,
        approve: ApproveFn,
        audit_path: Path,
        clock: Callable[[], float] = time.monotonic,
        idle: Callable[[], None] | None = None,
    ) -> None:
        self._store = store
        self._approve = approve
        self._audit_path = audit_path
        self._clock = clock
        # Appelé en boucle pendant qu'une commande tourne : l'interface traite ses événements et ne se fige pas.
        self._idle = idle
        self._grants: dict[tuple[str, str, str], float] = {}
        self._trust_until = 0.0
        self._refusals = 0
        self._cooldown_until = 0.0

    # --- point d'entrée --------------------------------------------------------

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        action = request.get("action")
        try:
            if action == "list":
                return {"ok": True, "data": self._store.list_metadata()}
            if action == "status":
                return {
                    "ok": True,
                    "data": {"unlocked": True, "trust_seconds": int(self.trust_remaining()), "version": __version__},
                }
            if action == "gh_secret":
                return self._gh_secret(request)
            if action == "run":
                return self._run(request)
            if action == "exec":
                return self._exec(request)
            if action == "declare":
                return self._declare(request)
            if action == "set":
                return self._set(request)
            if action == "project_add":
                return self._project_add(request)
            if action == "export_env":
                return self._export_env(request)
            return _error(f"Action inconnue : {action}")
        except VaultError as exc:
            return _error(str(exc))

    # --- actions ---------------------------------------------------------------

    def _declare(self, request: dict[str, Any]) -> dict[str, Any]:
        """Crée des entrées en attente (sans valeur). Aucun secret, donc aucune approbation demandée.

        Le droit d'utiliser l'entrée dans un projet reste à l'utilisateur, dans l'interface.
        """
        names = request.get("names")
        if not isinstance(names, list) or not names or len(names) > MAX_MAPPINGS:
            raise VaultError(f"Indique entre 1 et {MAX_MAPPINGS} noms")
        names = [validate_name(str(name)) for name in names]
        created: list[str] = []
        existing: list[str] = []
        for name in names:
            if self._store.declare(name):
                created.append(name)
                result = "créée en attente"
            else:
                existing.append(name)
                result = "existe déjà"
            self._audit("declare", name, "coffre", "auto", result)
        return {"ok": True, "data": {"created": created, "existing": existing}}

    def _project_add(self, request: dict[str, Any]) -> dict[str, Any]:
        """Enregistre un dossier comme projet. Approbation demandée, sauf en mode confiance.

        Ajoute des droits sans jamais en retirer : si le projet existe déjà, les entrées demandées s'y ajoutent.
        """
        directory = request.get("directory")
        if not isinstance(directory, str) or not directory:
            raise VaultError("Dossier manquant")
        path = normalize_dir(directory)
        _refuse_too_broad(path)
        if not os.path.isdir(path):
            raise VaultError(f"Dossier introuvable : {directory}")
        if request.get("all") is True:
            names = [row["name"] for row in self._store.list_metadata()]
        else:
            raw = request.get("names")
            if not isinstance(raw, list) or not raw or len(raw) > MAX_MAPPINGS:
                raise VaultError(f"Indique entre 1 et {MAX_MAPPINGS} noms, ou tout le coffre")
            names = [validate_name(str(name)) for name in raw]
        unknown = [name for name in names if name not in self._store]
        if unknown:
            raise VaultError(f"Entrée inconnue : {', '.join(unknown)}")
        if not names:
            raise VaultError("Le coffre est vide")

        shown = _printable(path)
        listed = ", ".join(sorted(names))
        summary = f"Enregistrer le dossier « {shown} » comme projet\nEntrées autorisées : {listed}"
        label = self._decide(summary, action="project_add", name=",".join(sorted(names)), target=shown)
        if label is None:
            return _error(REFUSED_MESSAGE, "refused")

        merged = sorted(set(names) | self._existing_entries(path))
        self._store.set_project(path, merged)
        self._audit("project_add", ",".join(sorted(names)), shown, label, "ok")
        return {"ok": True, "data": {"project": path, "entries": merged}}

    def _resolve(self, directory: str) -> tuple[str, str, str]:
        """(projet enregistré, racine où écrire, mention affichée dans la demande).

        Un worktree Git hors du dossier du projet est rattaché au projet de son dépôt principal : mêmes droits,
        jamais plus. La racine reste celle du worktree, pour que les fichiers écrits y restent.
        """
        try:
            project = self._store.resolve_project(directory)
            return project, project, ""
        except VaultError:
            located = _git_worktree(directory)
            if located is None:
                raise
            main_root, top = located
            try:
                project = self._store.resolve_project(main_root)
            except VaultError:
                raise VaultError(
                    "Aucun projet enregistré pour ce dossier ni pour son dépôt Git : "
                    "demande à l'utilisateur de l'ajouter dans Vault"
                ) from None
            return project, top, f"\nvia le worktree « {_printable(top)} »"

    def _existing_entries(self, path: str) -> set[str]:
        for row in self._store.list_projects():
            if row["path"] == path:
                return set(row["entries"])  # type: ignore[arg-type]
        return set()

    def _export_env(self, request: dict[str, Any]) -> dict[str, Any]:
        """Écrit un fichier .env avec des valeurs en clair, dans le dossier d'un projet enregistré.

        La valeur ne revient jamais à la CLI : elle va seulement dans le fichier.
        """
        directory = request.get("project")
        if not isinstance(directory, str) or not directory:
            raise VaultError("Dossier du projet manquant")
        project, root, via = self._resolve(directory)
        allowed = self._store.effective_entries(project)

        raw = request.get("mapping")
        if raw is None:
            mapping = {name: name for name in sorted(allowed) if not self._store.is_pending(name)}
        else:
            mapping = _checked_mapping(raw)
        if not mapping:
            raise VaultError("Aucune entrée à exporter (liste vide, ou toutes en attente)")
        for name in mapping.values():
            if name not in allowed:
                raise VaultError(f"« {name} » n'est pas autorisée pour le projet {project}")
            self._require_value(name)

        target = _checked_target(root, directory, request.get("file", ".env"))
        overwrite = request.get("overwrite") is True
        if os.path.lexists(target) and not overwrite:
            raise VaultError(f"{target} existe déjà : ajoute --overwrite pour le remplacer")

        shown = _printable(target)
        bindings = ", ".join(f"{var} ← {name}" for var, name in sorted(mapping.items()))
        summary = (
            f"Projet « {_printable(project)} »{via}\n"
            f"Écrire {len(mapping)} secret(s) EN CLAIR dans « {shown} »\n"
            f"Variables : {bindings}"
        )
        names = sorted(set(mapping.values()))
        label = self._decide(summary, action="export_env", name=",".join(names), target=shown)
        if label is None:
            return _error(REFUSED_MESSAGE, "refused")

        content = "".join(
            f"{var}={_dotenv_value(self._store.get_value(name))}\n" for var, name in sorted(mapping.items())
        )
        try:
            _write_text(target, content, overwrite)
        except OSError as exc:
            self._audit("export_env", ",".join(names), shown, label, "écriture impossible")
            return _error(f"Écriture impossible : {exc.strerror or exc.__class__.__name__}")
        self._mark_used(names)
        self._audit("export_env", ",".join(names), shown, label, "ok")
        data: dict[str, Any] = {"file": target, "count": len(mapping), "variables": sorted(mapping)}
        warning = _gitignore_warning(root, target)
        if warning:
            data["warning"] = warning
        return {"ok": True, "data": data}

    def _set(self, request: dict[str, Any]) -> dict[str, Any]:
        """Crée une entrée ou lui donne une valeur, que Claude fournit lui-même (valeur, génération ou script).

        La valeur ne revient jamais dans la réponse. Créer une entrée ou renseigner une entrée « en attente » n'expose
        aucun secret du coffre : aucune demande d'accord. Remplacer une valeur existante détruit celle de l'utilisateur :
        il faut `overwrite` ET sa confirmation, même en mode confiance.
        """
        name = validate_name(str(request.get("name", "")))
        exists = name in self._store
        pending = exists and self._store.is_pending(name)
        mode = request.get("mode")
        label = "auto"
        if exists and not pending:
            if request.get("overwrite") is not True:
                raise VaultError(
                    f"« {name} » a déjà une valeur : ajoute --overwrite pour la remplacer (l'utilisateur confirmera)"
                )
            summary = f"REMPLACER la valeur existante de « {name} » (l'ancienne sera perdue)"
            decided = self._decide(summary, action="set_overwrite", name=name, target="coffre")
            if decided is None:
                return _error(REFUSED_MESSAGE, "refused")
            label = decided

        source = ""
        if mode == "value":
            value = request.get("value")
            if not isinstance(value, str):
                raise VaultError("Valeur manquante")
            source = "valeur fournie"
        elif mode == "generate":
            length = request.get("length", 32)
            if not isinstance(length, int) or isinstance(length, bool) or not 8 <= length <= 512:
                raise VaultError("Longueur de génération : entre 8 et 512 caractères")
            value = secrets.token_urlsafe(length)[:length]
            source = f"générée ({length} caractères)"
        elif mode == "command":
            value, source = self._value_from_command(request)
        else:
            raise VaultError("Indique une valeur, --generate, --stdin ou --from-command")

        self._store.set(name, value)  # valide la valeur (non vide, taille maximale) puis écrit
        result = "remplacée" if exists and not pending else ("renseignée" if pending else "créée")
        self._audit("set", name, source, label, result)
        return {"ok": True, "data": {"name": name, "result": result, "length": len(value), "source": source}}

    def _value_from_command(self, request: dict[str, Any]) -> tuple[str, str]:
        """Lance un script sans aucun secret et garde sa sortie comme valeur. La sortie n'est jamais renvoyée."""
        argv = _checked_argv(request.get("argv"))
        cwd = _optional_dir(request.get("cwd"))
        command_line = subprocess.list2cmdline(argv)
        if len(command_line) > MAX_COMMAND_LENGTH:
            raise VaultError(f"Commande trop longue (plus de {MAX_COMMAND_LENGTH} caractères)")
        if cwd is not None:
            argv = [_resolve_program(argv[0], cwd), *argv[1:]]
        kwargs: dict[str, Any] = {
            "capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace",
            "stdin": subprocess.DEVNULL, "timeout": RUN_TIMEOUT_SECONDS, "check": False,
        }
        if cwd is not None:
            kwargs["cwd"] = cwd
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            done = self._run_waiting(argv, kwargs)
        except subprocess.TimeoutExpired:
            raise VaultError(f"Le script a dépassé {RUN_TIMEOUT_SECONDS} s : valeur non enregistrée") from None
        except FileNotFoundError:
            raise VaultError(f"Programme introuvable : {_printable(argv[0])}") from None
        except OSError as exc:
            raise VaultError(f"Impossible de lancer le script : {exc.strerror or exc.__class__.__name__}") from None
        if done.returncode != 0:
            tail = _printable((done.stderr or "").strip()[-300:])
            raise VaultError(f"Le script a échoué (code {done.returncode}) : valeur non enregistrée. {tail}".strip())
        value = (done.stdout or "").rstrip("\r\n")
        if not value:
            raise VaultError("Le script n'a rien écrit sur sa sortie : valeur non enregistrée")
        # Seul le nom du programme est noté : les arguments peuvent contenir des secrets (jeton dans une option).
        return value, f"script : {_printable(Path(argv[0]).name)}"

    def _gh_secret(self, request: dict[str, Any]) -> dict[str, Any]:
        name = validate_name(str(request.get("name", "")))
        repo = str(request.get("repo", ""))
        if not REPO_PATTERN.match(repo):
            raise VaultError("Dépôt invalide, format attendu : proprietaire/depot")
        value = self._require_value(name)
        gh = shutil.which("gh")
        if gh is None:
            raise VaultError("La commande gh est introuvable (GitHub CLI)")

        summary = f"Poser le secret GitHub « {name} » sur le dépôt {repo}"
        label = self._decide(summary, action="gh_secret", name=name, target=repo)
        if label is None:
            return _error(REFUSED_MESSAGE, "refused")

        return self._execute(
            [gh, "secret", "set", name, "--repo", repo],
            env=None,
            stdin=value,
            values=[value],
            action="gh_secret",
            names=[name],
            target=repo,
            label=label,
        )

    def _run(self, request: dict[str, Any]) -> dict[str, Any]:
        name = validate_name(str(request.get("name", "")))
        env_var = str(request.get("env_var", ""))
        if not ENV_NAME_PATTERN.match(env_var):
            raise VaultError("Nom de variable d'environnement invalide")
        argv = _checked_argv(request.get("argv"))
        value = self._require_value(name)

        # Affichage avec les guillemets de Windows : deux commandes différentes ne s'affichent jamais pareil.
        command_line = subprocess.list2cmdline(argv)
        if len(command_line) > MAX_COMMAND_LENGTH:
            raise VaultError(f"Commande trop longue (plus de {MAX_COMMAND_LENGTH} caractères)")
        shown = _printable(command_line)
        summary = f"Lancer « {shown} » avec le secret « {name} » dans ${env_var}"
        # L'autorisation temporaire est liée à la liste exacte d'arguments, pas à son affichage.
        label = self._decide(
            summary, action="run", name=name, target=shown, grant_key=json.dumps(argv, ensure_ascii=True)
        )
        if label is None:
            return _error(REFUSED_MESSAGE, "refused")

        return self._execute(
            argv,
            env={**_base_env(), env_var: value},
            stdin=None,
            values=[value],
            action="run",
            names=[name],
            target=shown,
            label=label,
            cwd=_optional_dir(request.get("cwd")),
        )

    def _exec(self, request: dict[str, Any]) -> dict[str, Any]:
        """Lance une commande avec plusieurs secrets, résolus depuis un projet enregistré. Une seule approbation."""
        directory = request.get("project")
        if not isinstance(directory, str) or not directory:
            raise VaultError("Dossier du projet manquant")
        raw_mapping = request.get("mapping")
        mapping = _checked_mapping(raw_mapping) if raw_mapping else {}

        # Le projet est celui du dossier courant, du plus proche parent enregistré, ou du dépôt d'un worktree Git.
        project, _root, via = self._resolve(directory)
        allowed = self._store.effective_entries(project)
        for name in mapping.values():
            if name not in allowed:
                raise VaultError(f"« {name} » n'est pas autorisée pour le projet {project}")
            self._require_value(name)
        if request.get("all") is True:
            # Toutes les entrées autorisées dans ce projet et déjà renseignées, sous leur propre nom.
            everything = [n for n in sorted(allowed) if n in self._store and not self._store.is_pending(n)]
            if len(mapping) + len(everything) > MAX_MAPPINGS:
                raise VaultError(f"Trop de secrets à fournir (plus de {MAX_MAPPINGS}) : indique-les un par un")
            for name in everything:
                mapping.setdefault(name, name)
        if not mapping:
            raise VaultError("Aucune référence de secret à résoudre")

        shell_command = request.get("shell")
        if shell_command is not None:
            argv, kind = _shell_argv(shell_command, request.get("with", "auto"))
            command_line = shell_command
            prefix = f"[{kind}] "
        else:
            argv = _checked_argv(request.get("argv"))
            command_line = subprocess.list2cmdline(argv)
            prefix = ""
        if len(command_line) > MAX_COMMAND_LENGTH:
            raise VaultError(f"Commande trop longue (plus de {MAX_COMMAND_LENGTH} caractères)")
        shown = prefix + _printable(command_line)
        bindings = ", ".join(f"{var} ← {name}" for var, name in sorted(mapping.items()))
        summary = f"Projet « {_printable(project)} »{via}\nLancer « {shown} »\nSecrets : {bindings}"
        names = sorted(set(mapping.values()))
        grant_key = json.dumps({"p": project, "m": sorted(mapping.items()), "a": argv}, ensure_ascii=True)
        label = self._decide(
            summary,
            action="exec",
            name=",".join(names),
            target=shown,
            grant_key=grant_key,
        )
        if label is None:
            return _error(REFUSED_MESSAGE, "refused")

        values = {var: self._store.get_value(name) for var, name in mapping.items()}
        return self._execute(
            argv,
            env={**_base_env(), **values},
            stdin=None,
            values=list(values.values()),
            action="exec",
            names=names,
            target=shown,
            label=label,
            cwd=_optional_dir(directory),
        )

    # --- exécution ---------------------------------------------------------------

    def _execute(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None,
        stdin: str | None,
        values: list[str],
        action: str,
        names: list[str],
        target: str,
        label: str,
        cwd: str | None = None,
    ) -> dict[str, Any]:
        """Lance la commande. Ne lève jamais : toute panne devient une réponse d'erreur pour la CLI.

        La commande tourne dans `cwd` (le dossier d'où la CLI a été lancée), comme dans un terminal.
        """
        if cwd is not None:
            argv = [_resolve_program(argv[0], cwd), *argv[1:]]
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",  # une sortie dans une autre page de code ne doit pas faire planter
            "timeout": RUN_TIMEOUT_SECONDS,
            "check": False,
        }
        if stdin is None:
            # Pas de clavier derrière l'application : une commande qui attend une saisie reçoit une fin de fichier
            # au lieu de rester bloquée jusqu'au délai maximal.
            kwargs["stdin"] = subprocess.DEVNULL
        else:
            kwargs["input"] = stdin
        if cwd is not None:
            kwargs["cwd"] = cwd
        if env is not None:
            kwargs["env"] = env
        if sys.platform == "win32":
            # L'application est une fenêtre sans console : sans ce drapeau, Windows ouvre un terminal visible,
            # au premier plan, pour chaque commande lancée. La sortie est de toute façon capturée.
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        try:
            completed = self._run_waiting(argv, kwargs)
        except subprocess.TimeoutExpired:
            self._mark_used(names)  # les valeurs ont bien été transmises à la commande
            self._audit(action, ",".join(names), target, label, "délai dépassé")
            return _error(
                f"Délai dépassé ({RUN_TIMEOUT_SECONDS} s), commande arrêtée. "
                "Elle attendait peut-être une saisie ou un serveur qui ne répond pas",
                "timeout",
            )
        except FileNotFoundError:
            self._audit(action, ",".join(names), target, label, "lancement impossible")
            return _error(
                f"Impossible de lancer la commande : programme introuvable ({_printable(argv[0])}). "
                f"Un chemin relatif part du dossier {_printable(cwd or os.getcwd())}. La commande est lancée "
                "directement, sans shell : pas de « cd », « export », « && » ni de variables « A=1 » en tête",
                "launch",
            )
        except OSError as exc:
            self._audit(action, ",".join(names), target, label, "lancement impossible")
            return _error(f"Impossible de lancer la commande : {_mask_all(str(exc), values)}", "launch")

        self._mark_used(names)
        result = "ok" if completed.returncode == 0 else f"code {completed.returncode}"
        self._audit(action, ",".join(names), target, label, result)
        return {
            "ok": completed.returncode == 0,
            "stdout": _mask_all(completed.stdout, values),
            "stderr": _mask_all(completed.stderr, values),
            "returncode": completed.returncode,
        }

    def _run_waiting(self, argv: list[str], kwargs: dict[str, Any]) -> subprocess.CompletedProcess:
        """subprocess.run, en laissant l'interface vivre pendant l'attente si `idle` est fourni.

        La commande tourne dans un fil à part ; le coffre, lui, n'est touché que par le fil principal.
        """
        if self._idle is None:
            return subprocess.run(argv, **kwargs)
        outcome: dict[str, Any] = {}

        def target() -> None:
            try:
                outcome["value"] = subprocess.run(argv, **kwargs)
            except BaseException as exc:  # noqa: BLE001 - relancée telle quelle dans le fil principal
                outcome["error"] = exc

        worker = threading.Thread(target=target, name="vault-command", daemon=True)
        worker.start()
        while worker.is_alive():
            self._idle()
            worker.join(0.05)
        if "error" in outcome:
            raise outcome["error"]
        return outcome["value"]

    # --- outils internes -------------------------------------------------------

    def _mark_used(self, names: list[str]) -> None:
        for name in names:
            self._store.mark_used(name)

    def _require_value(self, name: str) -> str:
        if name not in self._store:
            raise VaultError(f"Entrée inconnue : {name}")
        if self._store.is_pending(name):
            raise VaultError(f"« {name} » est en attente : sa valeur reste à renseigner dans Vault")
        return self._store.get_value(name)

    def _decide(
        self, summary: str, *, action: str, name: str, target: str, grant_key: str | None = None
    ) -> str | None:
        """Renvoie l'étiquette du journal si l'action est autorisée, None si elle est refusée."""
        now = self._clock()
        key = (action, name, grant_key if grant_key is not None else target)
        self._forget_expired_grants(now)

        # Mode confiance (activé par l'utilisateur seulement, 1 h) : aucune fenêtre d'accord pour ces actions.
        if action in TRUST_ACTIONS and now < self._trust_until:
            return TRUST_LABEL

        if key in self._grants:
            return "approuvé (temporaire)"
        if now < self._cooldown_until:
            self._audit(action, name, target, "refusé (trop de refus récents)", "-")
            return None

        answer = _normalize(self._approve(summary))
        if answer == DENY:
            self._audit(action, name, target, "refusé", "-")
            self._refusals += 1
            if self._refusals >= MAX_CONSECUTIVE_REFUSALS:
                self._cooldown_until = now + REFUSAL_COOLDOWN_SECONDS
                self._refusals = 0
            return None

        self._refusals = 0
        if answer == SESSION:
            self._grants[key] = now + TEMP_GRANT_SECONDS
            return "approuvé (temporaire)"
        return "approuvé"

    def enable_trust(self, seconds: float = TRUST_SECONDS) -> None:
        self._trust_until = self._clock() + seconds

    def disable_trust(self) -> None:
        self._trust_until = 0.0

    def trust_remaining(self) -> float:
        return max(0.0, self._trust_until - self._clock())

    def _forget_expired_grants(self, now: float) -> None:
        for key, expires in list(self._grants.items()):
            if expires <= now:
                del self._grants[key]

    def _audit(self, action: str, name: str, target: str, decision: str, result: str) -> None:
        """Journal sans jamais écrire la valeur du secret."""
        audit.append(
            self._audit_path,
            {
                "ts": _utc_now(),
                "action": action,
                "name": name,
                "target": target,
                "decision": decision,
                "result": result,
            },
        )


def _checked_argv(argv: Any) -> list[str]:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise VaultError("La commande doit être une liste d'arguments non vide")
    return argv


def _checked_mapping(mapping: Any) -> dict[str, str]:
    if not isinstance(mapping, dict) or not mapping:
        raise VaultError("Aucune référence de secret à résoudre")
    if len(mapping) > MAX_MAPPINGS:
        raise VaultError(f"Trop de références (plus de {MAX_MAPPINGS})")
    checked: dict[str, str] = {}
    for var, name in mapping.items():
        if not isinstance(var, str) or not ENV_NAME_PATTERN.match(var):
            raise VaultError(f"Nom de variable d'environnement invalide : {var!r}")
        if not isinstance(name, str):
            raise VaultError(f"Nom d'entrée invalide pour {var}")
        checked[var] = validate_name(name)
    return checked


def _normalize(answer: Any) -> str:
    if answer is True:
        return ONCE
    if answer in (ONCE, SESSION):
        return answer
    return DENY


def _printable(text: str) -> str:
    """Rend visibles les caractères de contrôle (retours à la ligne, etc.) au lieu de les interpréter."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _error(message: str, reason: str = "error") -> dict[str, Any]:
    """Réponse d'échec. `reason` permet à la CLI de choisir un code de sortie : refused, timeout, launch, error."""
    return {"ok": False, "error": message, "reason": reason}


def _base_env() -> dict[str, str]:
    """Environnement du processus, sans rien qui vienne de la CLI."""
    return dict(os.environ)


def _mask_all(text: str | None, secrets: list[str]) -> str:
    """Remplace chaque valeur (brute et en base64) par MASK dans une sortie."""
    if not text:
        return ""
    for secret in secrets:
        for needle in {secret, base64.b64encode(secret.encode("utf-8")).decode("ascii")}:
            text = text.replace(needle, MASK)
    return text


def _git_worktree(directory: str) -> tuple[str, str] | None:
    """(dossier principal du dépôt, racine du worktree) si `directory` est dans un worktree Git, sinon None."""
    git = shutil.which("git")
    if git is None or not os.path.isdir(directory):
        return None
    kwargs: dict[str, Any] = {"capture_output": True, "text": True, "timeout": 10, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        done = subprocess.run(
            [git, "-C", directory, "rev-parse", "--path-format=absolute", "--git-common-dir", "--show-toplevel"],
            **kwargs,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    lines = done.stdout.strip().splitlines()
    if done.returncode != 0 or len(lines) != 2:
        return None
    common, top = (os.path.normpath(line) for line in lines)
    if os.path.basename(common).lower() != ".git":
        return None  # dépôt nu ou disposition inhabituelle : pas de rattachement
    return os.path.dirname(common), top


SHELL_KINDS = ("auto", "bash", "powershell", "cmd")


def _git_bash() -> str | None:
    """bash de Git pour Windows (jamais le bash de WSL, qui n'a pas les chemins Windows)."""
    candidates: list[Path] = []
    git = shutil.which("git")
    if git:
        root = Path(git).resolve().parent.parent
        candidates += [root / "bin" / "bash.exe", root / "usr" / "bin" / "bash.exe"]
    for variable in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(variable)
        if base:
            candidates.append(Path(base) / "Git" / "bin" / "bash.exe")
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "Programs" / "Git" / "bin" / "bash.exe")
    return next((str(c) for c in candidates if c.is_file()), None)


def _shell_argv(command: Any, kind: Any = "auto") -> tuple[list[str], str]:
    """(arguments, nom du shell) pour lancer une ligne de commande avec `&&`, tubes, variables… comme dans un terminal."""
    if not isinstance(command, str) or not command.strip():
        raise VaultError("Commande vide")
    if kind not in SHELL_KINDS:
        raise VaultError(f"Shell inconnu : {kind} ({', '.join(SHELL_KINDS)})")
    if "\x00" in command:
        raise VaultError("Commande invalide")
    windows = sys.platform == "win32"
    bash = (_git_bash() if windows else shutil.which("bash")) if kind in ("auto", "bash") else None
    if kind == "bash":
        if bash is None:
            raise VaultError("bash est introuvable (installe Git pour Windows), ou choisis powershell ou cmd")
        return [bash, "-c", command], "bash"
    if kind == "auto" and bash is not None:
        return [bash, "-c", command], "bash"
    if kind in ("auto", "powershell") and windows:
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if exe is None:
            raise VaultError("PowerShell est introuvable")
        return [exe, "-NoProfile", "-NonInteractive", "-Command", command], "powershell"
    if kind == "cmd" and windows:
        return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/s", "/c", command], "cmd"
    if not windows and kind in ("auto", "powershell", "cmd"):
        sh = shutil.which("sh")
        if kind == "auto" and sh:
            return [sh, "-c", command], "sh"
    raise VaultError(f"Le shell « {kind} » n'est pas disponible sur ce système")


def _optional_dir(value: Any) -> str | None:
    """Dossier de travail demandé par la CLI : absent, ou un dossier existant."""
    if value is None:
        return None
    if not isinstance(value, str) or not value or not os.path.isdir(value):
        raise VaultError(f"Dossier de travail introuvable : {value!r}")
    return os.path.abspath(value)


def _resolve_program(program: str, cwd: str) -> str:
    """Un programme donné par un chemin relatif (`.venv/Scripts/python.exe`) part du dossier de travail.

    Windows le chercherait sinon dans le dossier de l'application. Un simple nom (`python`) reste cherché dans le PATH.
    """
    if os.path.isabs(program) or not any(sep in program for sep in ("/", "\\")):
        return program
    return os.path.normpath(os.path.join(cwd, program))


def _refuse_too_broad(path: str) -> None:
    """Un projet couvre tous ses sous-dossiers : refuse une racine de disque, le dossier personnel et ses parents."""
    if os.path.dirname(path) == path:
        raise VaultError("Un disque entier ne peut pas être un projet")
    home = normalize_dir(str(Path.home()))
    if path == home or home.startswith(path.rstrip(os.sep + "/") + os.sep):
        raise VaultError("Le dossier personnel (ou l'un de ses parents) est trop large pour être un projet")


def _checked_target(project: str, directory: str, file_name: Any) -> str:
    """Chemin du fichier à écrire : doit rester dans le dossier du projet, sans lien symbolique qui en sorte."""
    if not isinstance(file_name, str) or not file_name or "\x00" in file_name:
        raise VaultError("Nom de fichier invalide")
    candidate = os.path.abspath(os.path.join(directory, file_name))
    parent = os.path.realpath(os.path.dirname(candidate))
    root = os.path.normcase(os.path.realpath(project))
    low = os.path.normcase(parent)
    if low != root and not low.startswith(root + os.sep):
        raise VaultError("Le fichier doit rester dans le dossier du projet")
    if os.path.isdir(candidate):
        raise VaultError("La cible est un dossier")
    return os.path.join(parent, os.path.basename(candidate))


_PLAIN_VALUE = re.compile(r"^[A-Za-z0-9_./:@+=,%-]+$")


def _dotenv_value(value: str) -> str:
    """Valeur au format .env : brute si elle est simple, sinon entre guillemets avec échappements."""
    if _PLAIN_VALUE.match(value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n")
    return f'"{escaped}"'


def _write_text(target: str, content: str, overwrite: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if overwrite else os.O_EXCL) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(content.encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())


def _gitignore_warning(project: str, target: str) -> str | None:
    """Prévient si le fichier est dans un dépôt git sans règle qui l'ignore (risque de le versionner par erreur)."""
    if not os.path.isdir(os.path.join(project, ".git")):
        return None
    name = os.path.basename(target)
    try:
        lines = Path(project, ".gitignore").read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    ignored = any(line.strip().lstrip("/") in (name, ".env", ".env*", "*.env") for line in lines)
    return None if ignored else f"{name} n'est pas dans .gitignore : ne le versionne pas"
