# Changelog

## 0.3.0

- Le **mode confiance** est maintenant un vrai contournement : plus aucune fenêtre d'accord, `vault run` et
  `vault gh-secret` compris (avant, seuls `exec`, `export-env` et `project-add` étaient couverts). Seule exception :
  remplacer la valeur d'une entrée qui en a déjà une redemande toujours l'accord.
- Correctif : le verrouillage automatique après 5 min d'inactivité effaçait le mode confiance en cours d'heure. Il est
  suspendu pendant le mode confiance (la mise en veille et le verrouillage manuel le coupent toujours).
- Correctif : la liste se met à jour toute seule quand Claude crée ou remplit des entrées (avant, il fallait fermer et
  rouvrir l'application). Bouton **Rafraîchir**, raccourci **F5**, menu Outils, et rechargement au retour sur la fenêtre.
- `vault set NOM` : Claude crée une entrée ou lui donne une valeur (`--value`, `--stdin`, `--generate --length N`, ou
  `-- script` dont la sortie devient la valeur). La valeur n'est jamais renvoyée ni journalisée ; seul le nom du
  programme du script est noté. Remplacer une valeur existante exige `--overwrite` et la confirmation de l'utilisateur.
- `vault exec` plus souple : `-s NOM` ou `-s VARIABLE=NOM` (plus besoin de `.env.vault`), `--all` (toutes les entrées
  renseignées du projet), `-c "ligne de shell"` avec `&&`, tubes et variables (bash de Git, sinon PowerShell ;
  `--with bash|powershell|cmd`).

## 0.2.6

- Correctif : `vault exec` et `vault run` lançaient la commande dans le dossier de l'application, pas dans celui
  du projet. Un chemin relatif (`.venv/Scripts/python.exe`, `script.py`) échouait en « lancement impossible ».
  La commande tourne maintenant dans le dossier d'où la CLI est lancée.
- Correctif : la CLI abandonnait à 130 s (« pas de réponse de l'application ») alors que la commande pouvait tourner
  jusqu'à 300 s. Elle attend maintenant l'approbation plus la durée maximale de la commande.
- L'interface ne se fige plus pendant qu'une commande tourne.
- Une commande qui attend une saisie reçoit une fin de fichier au lieu de rester bloquée jusqu'au délai.
- Message clair quand le programme est introuvable (lancement sans shell : pas de `cd`, `&&`, `A=1 commande`).
- Sortie de la CLI en UTF-8 dans un tube (Git Bash, agents) : les accents n'arrivent plus abîmés.
- `vault status` : application ouverte ? coffre déverrouillé ? mode confiance actif, et pour combien de temps ? Sans demande ni valeur.
- `vault log --last N` : dernières demandes du journal (heure, action, décision, issue), sans valeurs.
- Codes de sortie distincts : 1 erreur de Vault, 2 application fermée ou verrouillée, 3 refusé, 4 sans réponse, 5 commande arrêtée après 300 s, 6 programme introuvable. Le code de la commande lancée est inchangé.
- Worktrees Git : depuis un worktree hors du dossier du projet, la demande est rattachée au projet du dépôt principal (mêmes droits, jamais plus) ; la fenêtre d'accord l'indique.
- `vault --version`.
- (0.2.5 n'a pas été publiée : ses correctifs sont inclus ici.)

## 0.2.4

- `vault export-env` : écrit un fichier `.env` avec les valeurs en clair dans le dossier d'un projet enregistré (jamais ailleurs, jamais par-dessus un fichier existant sans `--overwrite`), avec renommage `VARIABLE=NOM` et avertissement si `.gitignore` ne l'ignore pas.
- `vault project-add` : enregistre un dossier comme projet avec les entrées choisies (ou `--all`). Le dossier personnel, ses parents et les racines de disque sont refusés. Les droits s'ajoutent, ne se retirent jamais.
- Ces deux commandes demandent l'accord de l'utilisateur, sauf pendant le mode confiance (1 h), qui les couvre maintenant avec `vault exec`. `vault run` et `vault gh-secret` restent toujours soumis à approbation.
- Le texte de confirmation du mode confiance détaille ce qu'il permet.

## 0.2.3

- Correctif : `vault exec` et `vault run` ouvraient un terminal visible, au premier plan, à chaque commande lancée
  (l'interface n'a pas de console, donc Windows en créait une). La commande tourne maintenant sans fenêtre, sa sortie
  reste capturée et masquée comme avant.

## 0.2.2

- Outils → Projets : ajouter un dossier, modifier ses droits, retirer un projet, depuis l'interface.
- Sauvegarde chiffrée du coffre et restauration, avec un mot de passe propre à la sauvegarde.
- Import d'un fichier `.env` (noms affichés, jamais les valeurs), dates d'expiration avec rappel, étiquettes.
- Raccourcis clavier, menu des entrées récentes dans la zone de notification, générateur de valeur aléatoire,
  copie de `NOM=vault:NOM`, notification Windows à chaque demande d'accès.

## 0.2.1

- Interface : un double-clic sur une entrée ouvre la modification de la valeur (avant, il copiait).
- Interface : icônes du jeu PyPlayer sur Ajouter, Modifier et Supprimer, blanches sur fond sombre et sombres sur fond
  clair, qui suivent le thème Windows.
- Mode confiance (Outils → Mode confiance) : pendant 1 h, `vault exec` tourne sans demande dans les projets enregistrés.
  Désactivé par défaut, activé uniquement depuis l'interface, arrêté au verrouillage. `vault run` reste soumis à approbation.

## 0.2.0

- Projects: register a folder in the app with the entries it may use. Sub-projects can only reduce their parent's
  rights. Claude cannot register a project or change its rights.
- `vault exec` runs a command with every secret referenced in a `.env.vault` file (`KEY=vault:NAME`), after one approval.
  The file never holds values; a plain value makes the command fail.
- `vault declare NOM…` : crée des entrées **en attente**, sans valeur. Claude peut déclarer les clés qui manquent sans
  jamais voir de secret ; l'utilisateur renseigne la valeur dans l'interface. Les entrées en attente sont marquées dans
  `vault list` et dans l'interface, et `vault exec` / `vault run` les refusent.

## 0.1.2

- Build: the executables are now compiled as folders (Nuitka standalone) instead of single files. The single-file
  build was flagged by Windows Defender as a false positive (`Program:Win32/Contebrew.A!ml`), because it extracts a
  DLL into a temporary folder at each launch. The installer and the portable zip now ship the whole folders.

## 0.1.1

- Fix: the logo was not shown in the window and taskbar. The window now reads it from the package,
  including in the compiled executable, and no longer falls back to a generic Windows icon.
- Fix: a second instance of Vault could silently take over the local channel of the first one. It is now
  refused with a message.

## 0.1.0

First public version.

- Desktop interface (Qt): create and unlock the vault, add, edit, copy, delete and search entries.
- Command line: `vault list`, `vault gui`, `vault gh-secret`, `vault run`. No command prints a value.
- Approval dialog for each use, with a choice of once or a 10-minute grant for an exact command.
- Output masking (raw and base64), audit log without values, journal viewer in the interface.
- Automatic lock after 5 minutes of inactivity, after a Windows sleep, and when the session is locked.
- Master password change, with verification of the current password.
- Clipboard copy with automatic clearing after 15 seconds.
- Tray icon, optional launch at Windows startup.
- Logo, used as the window, tray and executable icon.
- Windows installer (Inno Setup, per-user, no administrator rights) with the `vault` command added to the PATH,
  and a portable zip. Both ship `vault-gui.exe` (application) and `vault.exe` (command line). Uninstalling
  never deletes the vault.
- Delay after repeated wrong master passwords.
- Refusals stop being displayed after 5 in a row, for 2 minutes.
- Encryption format v2: scrypt parameters stored and authenticated; format v1 files still open.
