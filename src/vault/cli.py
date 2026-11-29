"""CLI : commandes déléguées à l'application, sauf `gui`. Aucune ne renvoie une valeur."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence

from vault.ipc import ServerUnavailable, send_request


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vault", description="Coffre de secrets (sans affichage des valeurs)")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    sub.add_parser("list", help="Liste les noms et les dates (jamais les valeurs)")
    sub.add_parser("gui", help="Ouvre l'interface graphique du coffre")

    decl = sub.add_parser(
        "declare",
        help="Crée une entrée en attente, sans valeur : l'utilisateur la renseigne ensuite dans Vault",
    )
    decl.add_argument("names", nargs="+", help="Noms des entrées à déclarer")

    padd = sub.add_parser(
        "project-add",
        help="Enregistre un dossier comme projet avec les entrées indiquées (approbation, ou mode confiance)",
    )
    padd.add_argument("names", nargs="*", help="Entrées autorisées dans ce projet")
    padd.add_argument("--all", action="store_true", help="Autorise toutes les entrées du coffre")
    padd.add_argument("--dir", default=None, help="Dossier à enregistrer (défaut : le dossier courant)")

    exp = sub.add_parser(
        "export-env",
        help="Écrit un fichier .env en clair dans le projet (approbation, ou mode confiance). "
        "Ne lis pas ce fichier : passe-le à l'outil qui en a besoin",
    )
    exp.add_argument(
        "items", nargs="*", help="NOM, ou VARIABLE=NOM pour renommer. Sans argument : toutes les entrées du projet"
    )
    exp.add_argument("--file", default=".env", help="Fichier à écrire, dans le dossier du projet (défaut : .env)")
    exp.add_argument("--overwrite", action="store_true", help="Remplace le fichier s'il existe déjà")

    gh = sub.add_parser("gh-secret", help="Pose un secret GitHub Actions avec une valeur du coffre")
    gh.add_argument("name", help="Nom de l'entrée dans le coffre")
    gh.add_argument("--repo", required=True, help="Dépôt cible, au format proprietaire/depot")

    run = sub.add_parser("run", help="Lance une commande avec une valeur dans une variable d'environnement")
    run.add_argument("name", help="Nom de l'entrée dans le coffre")
    run.add_argument("env_var", help="Variable d'environnement qui recevra la valeur")
    run.add_argument("argv", nargs=argparse.REMAINDER, help="Commande à lancer, après --")

    ex = sub.add_parser(
        "exec",
        help="Lance une commande avec tous les secrets référencés dans un fichier (KEY=vault:NOM)",
    )
    ex.add_argument("--env", default=DEFAULT_ENV_FILE, help=f"Fichier de références (défaut : {DEFAULT_ENV_FILE})")
    ex.add_argument("argv", nargs=argparse.REMAINDER, help="Commande à lancer, après --")
    return parser


DEFAULT_ENV_FILE = ".env.vault"
REFERENCE_LINE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*vault:([A-Za-z_][A-Za-z0-9_]{0,63})\s*(?:#.*)?$"
)
COMMENT_LINE = re.compile(r"^\s*(?:#.*)?$")


def parse_references(text: str) -> dict[str, str]:
    """Lit un fichier de références `VARIABLE=vault:NOM`. Refuse toute valeur en clair."""
    mapping: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if COMMENT_LINE.match(line):
            continue
        match = REFERENCE_LINE.match(line)
        if match is None:
            raise ValueError(
                f"ligne {number} : seules les références « VARIABLE=vault:NOM » sont acceptées, "
                "jamais une valeur en clair"
            )
        var, name = match.groups()
        if var in mapping:
            raise ValueError(f"ligne {number} : la variable {var} est déjà définie")
        mapping[var] = name
    return mapping


def _utf8_output() -> None:
    """Sortie en UTF-8 quand elle part dans un tube ou un fichier (Git Bash, outils d'agents).

    Sinon Python écrit dans la page de code Windows (cp1252) et les accents arrivent abîmés. Une vraie console
    Windows reçoit déjà de l'Unicode : on n'y touche pas, ni si l'utilisateur a choisi PYTHONIOENCODING.
    """
    if os.environ.get("PYTHONIOENCODING"):
        return
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass  # flux remplacé (tests, outils) : on le laisse tel quel


def main(argv: Sequence[str] | None = None) -> int:
    _utf8_output()
    args = build_parser().parse_args(argv)
    try:
        if args.subcommand == "gui":
            # Qt n'est importé que pour cette commande : les autres restent instantanées.
            from vault.app import main as gui_main

            return gui_main()
        if args.subcommand == "list":
            return _list()
        if args.subcommand == "declare":
            return _declare(args.names)
        if args.subcommand == "project-add":
            return _project_add(args.dir, args.names, args.all)
        if args.subcommand == "export-env":
            return _export_env(args.items, args.file, args.overwrite)
        if args.subcommand == "gh-secret":
            return _gh_secret(args.name, args.repo)
        if args.subcommand == "exec":
            return _exec(args.env, args.argv)
        return _run(args.name, args.env_var, args.argv)
    except ServerUnavailable as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1


def _request(payload: dict) -> dict:
    return send_request(payload)


def _list() -> int:
    reply = _request({"action": "list"})
    if not reply.get("ok"):
        return _fail(reply)
    rows = reply["data"]
    if not rows:
        print("Coffre vide.")
        return 0
    print(f"{'NOM':<32} {'CRÉÉ':<22} {'MODIFIÉ':<22} DERNIER USAGE")
    for row in rows:
        usage = "à renseigner" if row.get("pending") else (row["last_used"] or "-")
        print(f"{row['name']:<32} {row['created']:<22} {row['updated']:<22} {usage}")
    return 0


def _declare(names: list[str]) -> int:
    reply = _request({"action": "declare", "names": names})
    if not reply.get("ok"):
        return _fail(reply)
    data = reply["data"]
    for name in data["created"]:
        print(f"Créée en attente : {name} (à renseigner dans Vault)")
    for name in data["existing"]:
        print(f"Déjà présente : {name}")
    return 0


def _project_add(directory: str | None, names: list[str], everything: bool) -> int:
    if not names and not everything:
        print("Erreur : indique des entrées, ou --all", file=sys.stderr)
        return 1
    payload: dict = {"action": "project_add", "directory": os.path.abspath(directory or os.getcwd())}
    if everything:
        payload["all"] = True
    else:
        payload["names"] = names
    reply = _request(payload)
    if not reply.get("ok"):
        return _fail(reply)
    data = reply["data"]
    print(f"Projet enregistré : {data['project']}")
    print(f"Entrées autorisées : {', '.join(data['entries'])}")
    return 0


def _export_env(items: list[str], file_name: str, overwrite: bool) -> int:
    mapping: dict[str, str] | None = None
    if items:
        mapping = {}
        for item in items:
            var, _, name = item.partition("=")
            var, name = (var, name) if name else (item, item)
            if var in mapping:
                print(f"Erreur : la variable {var} est déjà demandée", file=sys.stderr)
                return 1
            mapping[var] = name
    payload = {"action": "export_env", "project": os.getcwd(), "file": file_name, "overwrite": overwrite}
    if mapping is not None:
        payload["mapping"] = mapping
    reply = _request(payload)
    if not reply.get("ok"):
        return _fail(reply)
    data = reply["data"]
    print(f"Écrit : {data['file']} ({data['count']} variable(s) : {', '.join(data['variables'])})")
    if data.get("warning"):
        print(f"Attention : {data['warning']}", file=sys.stderr)
    return 0


def _gh_secret(name: str, repo: str) -> int:
    reply = _request({"action": "gh_secret", "name": name, "repo": repo})
    return _emit(reply)


def _run(name: str, env_var: str, command: list[str]) -> int:
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("Erreur : indique la commande après --", file=sys.stderr)
        return 1
    reply = _request({"action": "run", "name": name, "env_var": env_var, "argv": command, "cwd": os.getcwd()})
    code = _emit(reply)
    return code


def _exec(env_file: str, command: list[str]) -> int:
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("Erreur : indique la commande après --", file=sys.stderr)
        return 1
    try:
        with open(env_file, encoding="utf-8") as handle:
            mapping = parse_references(handle.read())
    except OSError as exc:
        print(f"Erreur : fichier de références illisible ({exc})", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Erreur : {env_file} : {exc}", file=sys.stderr)
        return 1
    if not mapping:
        print(f"Erreur : {env_file} ne contient aucune référence", file=sys.stderr)
        return 1
    # Seuls les noms partent vers l'application : aucune valeur ne passe par la CLI.
    reply = _request({"action": "exec", "project": os.getcwd(), "mapping": mapping, "argv": command})
    return _emit(reply)


def _emit(reply: dict) -> int:
    if "stdout" in reply and reply["stdout"]:
        sys.stdout.write(reply["stdout"])
    if "stderr" in reply and reply["stderr"]:
        sys.stderr.write(reply["stderr"])
    if not reply.get("ok") and "error" in reply:
        return _fail(reply)
    return 0 if reply.get("ok") else int(reply.get("returncode") or 1)


def _fail(reply: dict) -> int:
    print(f"Erreur : {reply.get('error', 'échec')}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
