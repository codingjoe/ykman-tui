"""Check that the unlock prompts reach the service."""

from ykman_tui.app import YkmanTui


def _capture_unlock(monkeypatch, tab_id: str) -> tuple[list, list]:
    app = YkmanTui()
    app.current_device_id = 1
    app.active_tab = tab_id
    prompts: list = []
    unlock_calls: list = []
    monkeypatch.setattr(
        app,
        "push_screen",
        lambda screen, callback: prompts.append((screen, callback)),
    )
    monkeypatch.setattr(
        app,
        "_unlock_fido",
        lambda device_id, pin: unlock_calls.append((device_id, pin)),
    )
    monkeypatch.setattr(
        app,
        "_unlock_oath",
        lambda device_id, password: unlock_calls.append((device_id, password)),
    )
    app.action_unlock()
    return prompts, unlock_calls


def test_action_unlock__fido2(monkeypatch):
    """Prompt for the FIDO2 PIN."""
    prompts, unlock_calls = _capture_unlock(monkeypatch, "fido2")

    prompts[0][1]("1234")

    assert unlock_calls == [(1, "1234")]


def test_action_unlock__oath(monkeypatch):
    """Prompt for the OATH password."""
    prompts, unlock_calls = _capture_unlock(monkeypatch, "oath")

    prompts[0][1]("secret")

    assert unlock_calls == [(1, "secret")]
