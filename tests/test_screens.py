"""Check that the key dialogs return what the app expects."""

from textual.app import App

from ykman_tui.screens import NewOpenPgpKeyScreen, OpenPgpConfirmScreen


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
