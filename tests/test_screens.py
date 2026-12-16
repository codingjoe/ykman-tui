"""Check that the key dialogs return what the app expects."""

from textual.app import App
from textual.widgets import Select

from ykman_tui.screens import (
    KeyPolicyScreen,
    NewOpenPgpKeyScreen,
    OpenPgpConfirmScreen,
)


class Harness(App):
    def __init__(self, modal) -> None:
        super().__init__()
        self.modal = modal

    def compose(self):
        yield self.modal


async def test_new_key_form_returns_each_policy():
    modal = NewOpenPgpKeyScreen()
    app = Harness(modal)
    async with app.run_test():
        form = app.screen.query_one(NewOpenPgpKeyScreen)
        form.query_one("#name").value = "Jane Doe"
        form.query_one("#email").value = "jane@example.com"
        form.query_one("#days").value = "365"
        form.query_one("#touch-auth").value = "Off"
        result: list = []
        form.dismiss = result.append

        form._continue()

    assert result == [
        ("Jane Doe", "jane@example.com", "365", "Once per session", "On", "On", "Off")
    ]


async def test_confirm_form_returns_both_pins():
    modal = OpenPgpConfirmScreen((("Name", "Jane Doe"),))
    app = Harness(modal)
    async with app.run_test():
        form = app.screen.query_one(OpenPgpConfirmScreen)
        form.query_one("#user-pin").value = "111111"
        form.query_one("#admin-pin").value = "22222222"
        result: list = []
        form.dismiss = result.append

        form._create()

    assert result == [("111111", "22222222")]


async def test_key_policy_screen__returns_both_policies():
    """Return the selected PIN and touch policies."""
    modal = KeyPolicyScreen(
        "Signature",
        "PIN check",
        ("Once per session", "Every use"),
        ("Off", "On", "Cached (15 s)"),
        title="Update Signature key policy",
        action_label="Save",
        action_id="save",
        pin_policy="Every use",
        touch_policy="Cached (15 s)",
    )
    app = Harness(modal)
    async with app.run_test():
        form = app.screen.query_one(KeyPolicyScreen)
        assert form.query_one("#pin-policy", Select).value == "Every use"
        assert form.query_one("#touch-policy", Select).value == "Cached (15 s)"
        form.query_one("#pin-policy", Select).value = "Once per session"
        form.query_one("#touch-policy", Select).value = "On"
        result: list = []
        form.dismiss = result.append

        form._accept()

    assert result == [("Once per session", "On")]


async def test_key_policy_screen__returns_touch_policy():
    """Return the touch policy when the slot has no PIN policy."""
    modal = KeyPolicyScreen(
        "Decryption",
        "PIN check",
        (),
        ("Off", "On", "Cached (15 s)"),
        title="Update Decryption key policy",
        action_label="Save",
        action_id="save",
        touch_policy="Cached (15 s)",
    )
    app = Harness(modal)
    async with app.run_test():
        form = app.screen.query_one(KeyPolicyScreen)
        assert not form.query("#pin-policy")
        result: list = []
        form.dismiss = result.append

        form._accept()

    assert result == [(None, "Cached (15 s)")]
