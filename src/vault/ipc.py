"""Canal local entre la CLI et l'appli : un tube nommé Qt, une requête JSON par ligne.

Le serveur tourne dans l'appli déverrouillée. La CLI ne voit jamais de valeur :
elle envoie une demande, et reçoit seulement la réponse du courtier.
"""

from __future__ import annotations

import json
import sys
import traceback
from datetime import datetime, timezone
from typing import Any

from PySide6.QtCore import QCoreApplication, QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

from vault.broker import RUN_TIMEOUT_SECONDS, Broker
from vault.paths import error_file, server_name

MAX_MESSAGE_BYTES = 64 * 1024
CLIENT_CONNECT_MS = 3_000
APPROVAL_SECONDS = 60  # durée de la fenêtre d'accord avant refus automatique
# La CLI attend plus longtemps que l'application : approbation, puis la commande jusqu'à son délai maximal.
# Avant, elle abandonnait à 130 s alors que la commande pouvait encore tourner jusqu'à 300 s.
CLIENT_REPLY_MS = (APPROVAL_SECONDS + RUN_TIMEOUT_SECONDS + 30) * 1000


class ServerUnavailable(Exception):
    """L'appli n'écoute pas (kind="closed") ou n'a pas répondu à temps (kind="no_reply")."""

    def __init__(self, message: str, kind: str = "closed") -> None:
        super().__init__(message)
        self.kind = kind


class BrokerServer(QObject):
    # Émis après chaque demande traitée : une commande longue ne doit pas passer pour une mise en veille.
    handled = Signal()
    # Émis en boucle pendant qu'une commande tourne : compte comme une activité (pas de verrouillage automatique).
    busy = Signal()

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._broker: Broker | None = None
        self._server = QLocalServer(self)
        # Seul l'utilisateur Windows qui a lancé l'appli peut se connecter.
        self._server.setSocketOptions(QLocalServer.UserAccessOption)
        self._server.newConnection.connect(self._on_connection)

    def start(self) -> None:
        if _is_listening(server_name()):
            # Une autre instance répond déjà : on ne prend pas sa place, on signale le conflit.
            raise RuntimeError("Vault est déjà ouvert")
        QLocalServer.removeServer(server_name())  # reste d'une instance fermée brutalement
        if not self._server.listen(server_name()):
            raise RuntimeError(f"Canal local indisponible : {self._server.errorString()}")

    def stop(self) -> None:
        self._broker = None
        self._server.close()

    def pulse(self) -> None:
        """Appelé par le courtier pendant une commande : l'interface vit, et l'inactivité ne la verrouille pas."""
        self.busy.emit()
        QCoreApplication.processEvents()

    @property
    def broker(self) -> Broker | None:
        return self._broker

    def set_broker(self, broker: Broker | None) -> None:
        """Branché au déverrouillage, débranché au verrouillage."""
        self._broker = broker

    def _on_connection(self) -> None:
        socket = self._server.nextPendingConnection()
        if socket is None:
            return
        data = bytearray()
        while b"\n" not in data and len(data) <= MAX_MESSAGE_BYTES:
            if not socket.waitForReadyRead(5_000):
                break
            data += bytes(socket.readAll())
        response = self._respond(bytes(data))
        socket.write((json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8"))
        socket.flush()
        socket.waitForBytesWritten(3_000)
        socket.disconnectFromServer()
        self.handled.emit()

    def _respond(self, raw: bytes) -> dict[str, Any]:
        if self._broker is None:
            return {"ok": False, "error": "Coffre verrouillé : ouvre l'application et déverrouille-le", "reason": "locked"}
        if len(raw) > MAX_MESSAGE_BYTES or b"\n" not in raw:
            return {"ok": False, "error": "Requête invalide ou incomplète"}
        try:
            request = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"ok": False, "error": "Requête illisible"}
        if not isinstance(request, dict):
            return {"ok": False, "error": "Requête invalide"}
        try:
            return self._broker.handle(request)
        except Exception:  # noqa: BLE001 - la CLI doit toujours recevoir une réponse, jamais attendre
            _log_error()
            return {"ok": False, "error": "Erreur interne du coffre (détails dans error.log)"}


def _is_listening(name: str) -> bool:
    """Vrai si un serveur répond déjà sous ce nom (une autre instance de Vault)."""
    probe = QLocalSocket()
    probe.connectToServer(name)
    connected = probe.waitForConnected(300)
    probe.abort()
    return connected


def _log_error() -> None:
    """Note l'exception en cours dans error.log (une application sans console n'affiche rien)."""
    path = error_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"--- {stamp}\n{traceback.format_exc()}\n")
    except OSError:
        pass  # impossible d'écrire le journal : on ne masque pas l'erreur d'origine pour autant


def send_request(request: dict[str, Any]) -> dict[str, Any]:
    """Envoie une requête à l'appli et attend la réponse (bloquant)."""
    QCoreApplication.instance() or QCoreApplication(sys.argv)
    socket = QLocalSocket()
    socket.connectToServer(server_name())
    if not socket.waitForConnected(CLIENT_CONNECT_MS):
        raise ServerUnavailable("L'application Vault n'est pas ouverte ou le coffre est verrouillé")

    socket.write((json.dumps(request, ensure_ascii=False) + "\n").encode("utf-8"))
    socket.flush()

    data = bytearray()
    while b"\n" not in data:
        if not socket.waitForReadyRead(CLIENT_REPLY_MS):
            break
        data += bytes(socket.readAll())
    socket.disconnectFromServer()

    if b"\n" not in data:
        raise ServerUnavailable(
            f"Pas de réponse de l'application après {CLIENT_REPLY_MS // 1000} s (fermée, ou commande bloquée)",
            "no_reply",
        )
    return json.loads(bytes(data).split(b"\n", 1)[0].decode("utf-8"))
