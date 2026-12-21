"""Interface : la liste suit ce que Claude crée, bouton Rafraîchir et F5, le mode confiance n'est pas effacé par le
verrouillage automatique."""

import time
from pathlib import Path

import pytest
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import QPushButton

from vault.app import AutoLocker, MainWindow, attach, connect_server_signals
from vault.broker import TRUST_SECONDS
from vault.ipc import BrokerServer
from vault.policy import IDLE_LOCK_SECONDS
from vault.store import VaultStore


@pytest.fixture
def setup(qapp, tmp_path: Path, monkeypatch):
    monkeypatch.setenv("VAULT_HOME", str(tmp_path))
    store = VaultStore.create(tmp_path / "vault.enc", "bon-mot-de-passe")
    store.set("EXISTING", "valeur")
    server = BrokerServer()
    window = MainWindow(store, server)
    attach(server, store, window)
    locker = AutoLocker(window.lock, window, idle_limit=window.idle_limit)
    connect_server_signals(server, window, locker)
    yield store, server, window, locker
    window.close()


def names(window: MainWindow) -> list[str]:
    return [window._table.item(r, 0).text() for r in range(window._table.rowCount())]


def test_list_follows_entries_created_by_claude_without_restart(setup) -> None:
    store, server, window, _ = setup
    assert names(window) == ["EXISTING"]
    reply = server.broker.handle({"action": "declare", "names": ["NEW_BY_CLAUDE"]})
    assert reply["ok"]
    assert "NEW_BY_CLAUDE" not in names(window), "avant le signal de fin de demande, la liste n'a pas bougé"
    server.handled.emit()  # ce que fait le serveur après chaque demande traitée
    assert "NEW_BY_CLAUDE" in names(window)


def test_list_follows_a_value_set_by_claude(setup) -> None:
    store, server, window, _ = setup
    server.broker.handle({"action": "declare", "names": ["WAITING"]})
    server.handled.emit()
    assert window._table.item(names(window).index("WAITING"), 4).text() == "à renseigner"
    server.broker.handle({"action": "set", "name": "WAITING", "mode": "value", "value": "v"})
    server.handled.emit()
    assert window._table.item(names(window).index("WAITING"), 4).text() != "à renseigner"


def test_refresh_button_exists_and_reloads_the_list(setup) -> None:
    store, server, window, _ = setup
    button = next(b for b in window.findChildren(QPushButton) if b.text() == "Rafraîchir")
    store.set("ADDED_BEHIND_ITS_BACK", "x")
    assert "ADDED_BEHIND_ITS_BACK" not in names(window)
    button.click()
    assert "ADDED_BEHIND_ITS_BACK" in names(window)


def test_f5_reloads_the_list(setup) -> None:
    store, _, window, _ = setup
    shortcuts = [s for s in window.findChildren(QShortcut) if s.key() == QKeySequence("F5")]
    assert shortcuts, "le raccourci F5 doit exister"
    store.set("ADDED_FOR_F5", "x")
    shortcuts[0].activated.emit()
    assert "ADDED_FOR_F5" in names(window)


def test_refresh_keeps_the_selected_row(setup) -> None:
    store, server, window, _ = setup
    store.set("AAA_FIRST", "x")
    window._refresh()
    window._table.selectRow(names(window).index("EXISTING"))
    store.set("AAB_INSERTED_ABOVE", "x")
    window._refresh()
    assert window._selected_name() == "EXISTING"


def test_refresh_menu_item_exists(setup) -> None:
    _, _, window, _ = setup
    labels = [a.text() for menu in window.menuBar().findChildren(type(window.menuBar().addMenu("x"))) for a in menu.actions()]
    assert any("Rafraîchir" in label for label in labels)


# --- mode confiance et verrouillage automatique ---------------------------------------------------


def test_idle_limit_is_normal_without_trust_and_long_with_it(setup) -> None:
    _, server, window, _ = setup
    assert window.idle_limit() == IDLE_LOCK_SECONDS
    server.broker.enable_trust()
    assert window.idle_limit() == TRUST_SECONDS
    server.broker.disable_trust()
    assert window.idle_limit() == IDLE_LOCK_SECONDS


def test_trust_survives_ten_minutes_of_inactivity_but_not_a_sleep(setup) -> None:
    """Défaut corrigé : le verrouillage à 5 min d'inactivité effaçait le mode confiance en cours d'heure."""
    _, server, window, _ = setup
    locked: list[int] = []
    locker = AutoLocker(lambda: locked.append(1), idle_limit=window.idle_limit)
    server.broker.enable_trust()
    locker._last_activity = time.time() - 600        # 10 min sans activité
    locker._tick()
    assert locked == [], "pendant le mode confiance, l'inactivité ne verrouille pas"
    locker._last_tick = time.time() - 120            # la machine a dormi
    locker._tick()
    assert locked == [1], "la mise en veille verrouille toujours"


def test_without_trust_ten_minutes_of_inactivity_still_lock(setup) -> None:
    _, _, window, _ = setup
    locked: list[int] = []
    locker = AutoLocker(lambda: locked.append(1), idle_limit=window.idle_limit)
    locker._last_activity = time.time() - 600
    locker._tick()
    assert locked == [1]


def test_trust_ends_after_an_hour_of_inactivity(setup) -> None:
    _, server, window, _ = setup
    locked: list[int] = []
    locker = AutoLocker(lambda: locked.append(1), idle_limit=window.idle_limit)
    server.broker.enable_trust()
    locker._last_activity = time.time() - TRUST_SECONDS - 5
    locker._tick()
    assert locked == [1]
