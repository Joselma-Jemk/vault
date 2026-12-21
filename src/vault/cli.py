"""CLI : commandes déléguées à l'application, sauf `gui`. Aucune ne renvoie une valeur."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Sequence

from vault import __version__
from vault.ipc import ServerUnavailable, send_request

# Codes de sortie de Vault. Si la commande a été lancée, c'est son propre code qui est renvoyé.
EXIT_ERROR = 1  # erreur de Vault : entrée inconnue, projet non enregistré, fichier de références invalide…
EXIT_UNAVAILABLE = 2  # application fermée, ou coffre verrouillé
EXIT_REFUSED = 3  # refusé par l'utilisateur (ou délai de la fenêtre d'accord écoulé)
EXIT_NO_REPLY = 4  # l'application n'a pas répondu à temps
EXIT_TIMEOUT = 5  # la commande a dépassé sa durée maximale et a été arrêtée
EXIT_LAUNCH = 6  # la commande n'a pas pu être lancée (programme introuvable)
REASON_CODES = {
    "locked": EXIT_UNAVAILABLE,
    "refused": EXIT_REFUSED,
    "timeout": EXIT_TIMEOUT,
    "launch": EXIT_LAUNCH,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vault", description="Coffre de secrets (sans affichage des valeurs)")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    parser.add_argument("--version", action="version", version=f"vault {__version__}")
    sub.add_parser("list", help="Liste les noms et les dates (jamais les valeurs)")
    sub.add_parser("gui", help="Ouvre l'interface graphique du coffre")
    sub.add_parser(
        "status", help="Application ouverte ? Coffre déverrouillé ? Mode confiance actif ? (code 0 si utilisable)"
    )
    log = sub.add_parser("log", help="Dernières demandes du journal : heure, action, issue. Jamais de valeurs")
    log.add_argument("--last", type=int, default=20, help="Nombre de lignes (défaut : 20, maximum : 500)")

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
        help="Lance une commande avec des secrets dans son environnement : fichier de références, -s ou --all",
        description="Secrets : un fichier de références (KEY=vault:NOM), et/ou -s NOM / -s VARIABLE=NOM, et/ou --all "
        "(toutes les entrées renseignées du projet). Commande : après --, ou une ligne de shell avec -c.",
    )
    ex.add_argument(
        "--env", default=None, help=f"Fichier de références (défaut : {DEFAULT_ENV_FILE} s'il existe, sinon aucun)"
    )
    ex.add_argument(
        "-s", "--secret", action="append", default=[], metavar="NOM|VARIABLE=NOM",
        help="Fournit cette entrée, sous son nom ou sous un autre nom de variable (répétable)",
    )
    ex.add_argument("--all", action="store_true", help="Fournit toutes les entrées renseignées du projet")
    ex.add_argument(
        "-c", "--command", dest="shell_command", default=None, metavar="LIGNE",
        help="Ligne de commande avec &&, tubes, variables… (bash de Git, sinon PowerShell) au lieu de -- COMMANDE",
    )
    ex.add_argument("--with", dest="shell_kind", default="auto", choices=["auto", "bash", "powershell", "cmd"],
                    help="Shell utilisé avec -c (défaut : auto)")
    ex.add_argument("argv", nargs=argparse.REMAINDER, help="Commande à lancer, après --")

    st = sub.add_parser(
        "set",
        help="Crée une entrée ou lui donne une valeur : valeur fournie, générée au hasard, ou sortie d'un script",
        description="La valeur n'est jamais affichée ni renvoyée. Créer une entrée ou renseigner une entrée en attente "
        "ne demande rien ; remplacer une valeur existante demande --overwrite et la confirmation de l'utilisateur.",
    )
    st.add_argument("name", help="Nom de l'entrée")
    source = st.add_mutually_exclusive_group()
    source.add_argument("--value", default=None, help="Valeur (visible dans la ligne de commande : préfère --stdin)")
    source.add_argument("--stdin", action="store_true", help="Lit la valeur sur l'entrée standard")
    source.add_argument("--generate", action="store_true", help="Génère une valeur aléatoire sûre")
    st.add_argument("--length", type=int, default=32, help="Longueur avec --generate (8 à 512, défaut : 32)")
    st.add_argument("--overwrite", action="store_true", help="Remplace une valeur existante (confirmation demandée)")
    # Le script (« -- commande… ») est séparé avant l'analyse : voir main(). Il est lancé sans aucun secret.
    st.epilog = "Avec -- COMMANDE... : la sortie de ce script devient la valeur."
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
    raw = list(sys.argv[1:] if argv is None else argv)
    script: list[str] = []
    if raw[:1] == ["set"] and "--" in raw:
        # `vault set NOM --value X` : un argument « reste de la ligne » avalerait les options. On coupe au premier --.
        cut = raw.index("--")
        raw, script = raw[:cut], raw[cut + 1 :]
    args = build_parser().parse_args(raw)
    args.script = script
    try:
        if args.subcommand == "gui":
            # Qt n'est importé que pour cette commande : les autres restent instantanées.
            from vault.app import main as gui_main

            return gui_main()
        if args.subcommand == "list":
            return _list()
        if args.subcommand == "status":
            return _status()
        if args.subcommand == "log":
            return _log(args.last)
        if args.subcommand == "declare":
            return _declare(args.names)
        if args.subcommand == "project-add":
            return _project_add(args.dir, args.names, args.all)
        if args.subcommand == "export-env":
            return _export_env(args.items, args.file, args.overwrite)
        if args.subcommand == "gh-secret":
            return _gh_secret(args.name, args.repo)
        if args.subcommand == "set":
            return _set(args)
        if args.subcommand == "exec":
            return _exec(args)
        return _run(args.name, args.env_var, args.argv)
    except ServerUnavailable as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return EXIT_NO_REPLY if exc.kind == "no_reply" else EXIT_UNAVAILABLE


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


def _secret_mapping(items: list[str]) -> dict[str, str]:
    """-s NOM ou -s VARIABLE=NOM -> {variable: nom}. Lève ValueError si une variable est demandée deux fois."""
    mapping: dict[str, str] = {}
    for item in items:
        var, _, name = item.partition("=")
        var, name = (var, name) if name else (item, item)
        if var in mapping:
            raise ValueError(f"la variable {var} est demandée deux fois")
        mapping[var] = name
    return mapping


def _exec(args: argparse.Namespace) -> int:
    command = args.argv[1:] if args.argv and args.argv[0] == "--" else list(args.argv)
    shell_command = args.shell_command
    if shell_command is None and not command:
        print("Erreur : indique la commande après --, ou une ligne avec -c", file=sys.stderr)
        return 1
    if shell_command is not None and command:
        print("Erreur : -c et une commande après -- ne se combinent pas", file=sys.stderr)
        return 1

    mapping: dict[str, str] = {}
    explicit = args.env is not None
    env_file = args.env if explicit else DEFAULT_ENV_FILE
    try:
        with open(env_file, encoding="utf-8") as handle:
            mapping.update(parse_references(handle.read()))
    except FileNotFoundError:
        if explicit or not (args.secret or args.all):
            print(
                f"Erreur : fichier de références introuvable ({env_file}). "
                "Donne les secrets avec -s NOM ou --all, ou crée ce fichier",
                file=sys.stderr,
            )
            return 1
    except OSError as exc:
        print(f"Erreur : fichier de références illisible ({exc})", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Erreur : {env_file} : {exc}", file=sys.stderr)
        return 1
    try:
        for var, name in _secret_mapping(args.secret).items():
            if var in mapping:
                raise ValueError(f"la variable {var} est déjà définie par {env_file}")
            mapping[var] = name
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    if not mapping and not args.all:
        print(f"Erreur : {env_file} ne contient aucune référence", file=sys.stderr)
        return 1

    # Seuls les noms partent vers l'application : aucune valeur ne passe par la CLI.
    payload: dict = {"action": "exec", "project": os.getcwd(), "mapping": mapping, "all": bool(args.all)}
    if shell_command is not None:
        payload.update({"shell": shell_command, "with": args.shell_kind})
    else:
        payload["argv"] = command
    return _emit(_request(payload))


def _set(args: argparse.Namespace) -> int:
    script = list(getattr(args, "script", []))
    payload: dict = {"action": "set", "name": args.name, "overwrite": bool(args.overwrite)}
    chosen = [bool(script), args.value is not None, args.stdin, args.generate]
    if sum(chosen) != 1:
        print(
            "Erreur : choisis une seule source : --value, --stdin, --generate, ou -- script",
            file=sys.stderr,
        )
        return 1
    if script:
        payload.update({"mode": "command", "argv": script, "cwd": os.getcwd()})
    elif args.generate:
        payload.update({"mode": "generate", "length": args.length})
    elif args.stdin:
        payload.update({"mode": "value", "value": sys.stdin.read().rstrip("\r\n")})
    else:
        payload.update({"mode": "value", "value": args.value})
    reply = _request(payload)
    if not reply.get("ok"):
        return _fail(reply)
    data = reply["data"]
    print(f"{data['name']} : {data['result']} ({data['length']} caractères, {data['source']}). Valeur non affichée.")
    return 0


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
    return REASON_CODES.get(str(reply.get("reason")), EXIT_ERROR)


def _status() -> int:
    """État de l'application, sans rien demander à l'utilisateur et sans valeur."""
    try:
        reply = _request({"action": "status"})
    except ServerUnavailable:
        print("Application : fermée (lance Vault depuis le menu Démarrer)")
        return EXIT_UNAVAILABLE
    if not reply.get("ok"):
        print("Application : ouverte")
        print("Coffre : verrouillé (déverrouille-le dans Vault)")
        return EXIT_UNAVAILABLE
    data = reply["data"]
    print("Application : ouverte")
    print("Coffre : déverrouillé")
    print(f"Version de l'application : {data.get('version', '?')} (CLI : {__version__})")
    seconds = int(data.get("trust_seconds") or 0)
    if seconds > 0:
        print(f"Mode confiance : actif, encore {seconds // 60} min {seconds % 60:02d} s")
    else:
        print("Mode confiance : inactif (chaque demande ouvre une fenêtre d'accord)")
    return 0


def _log(last: int) -> int:
    """Journal local, lu directement : utile même quand l'application est fermée. Il ne contient aucune valeur."""
    from vault import audit
    from vault.paths import audit_file

    rows = audit.read_recent(audit_file(), max(1, min(last, 500)))
    if not rows:
        print("Journal vide.")
        return 0
    for row in reversed(rows):  # du plus ancien au plus récent, comme un journal
        target = str(row.get("target", ""))
        if len(target) > 90:
            target = target[:87] + "..."
        print(
            f"{row.get('ts', '?')}  {row.get('action', '?'):<12} {row.get('decision', '?'):<22} "
            f"{row.get('result', '?'):<20} {row.get('name', '')}  {target}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
