from types import MappingProxyType

from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Select, Static
from yubikit.oath import CredentialData


class ConfirmScreen(ModalScreen[bool]):
    """Ask before a destructive action. A phrase must be typed first."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, message: str, phrase: str | None = None) -> None:
        super().__init__()
        self.message = message
        self.phrase = phrase

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.message, markup=False)
            if self.phrase is not None:
                yield Static(f'Type "{self.phrase}" to confirm.', markup=False)
                yield Input(id="phrase")
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(
                    "Confirm",
                    id="confirm",
                    variant="error",
                    disabled=self.phrase is not None,
                )

    def on_mount(self) -> None:
        if self.phrase is None:
            self.query_one("#cancel", Button).focus()
            return
        self.query_one("#phrase", Input).focus()

    @on(Input.Changed, "#phrase")
    def _typed(self, event: Input.Changed) -> None:
        self.query_one("#confirm", Button).disabled = event.value != self.phrase

    @on(Input.Submitted, "#phrase")
    def _submitted(self, event: Input.Submitted) -> None:
        self._confirm()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "confirm":
            self._confirm()
            return
        self.dismiss(False)

    def _confirm(self) -> None:
        if self.phrase is not None and (
            self.query_one("#phrase", Input).value != self.phrase
        ):
            return
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)


class SecretScreen(ModalScreen[str | None]):
    """Collect a hidden value without echo."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, prompt: str) -> None:
        super().__init__()
        self.prompt = prompt

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.prompt, markup=False)
            yield Input(password=True, id="secret")

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    @on(Input.Submitted)
    def _submitted(self, event: Input.Submitted) -> None:
        if event.value:
            self.dismiss(event.value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class NewOpenPgpKeyScreen(ModalScreen[tuple[str, str, str, str, str, str, str] | None]):
    """Collect the cardholder details for a new OpenPGP key set."""

    BINDINGS = [("escape", "cancel", "Cancel")]
    TOUCH_SLOTS = (
        ("sign", "Signature"),
        ("encr", "Decryption"),
        ("auth", "Authentication"),
    )

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("New OpenPGP P-384 keys", markup=False)
            yield Input(placeholder="Real name", id="name")
            yield Input(placeholder="Email address", id="email")
            yield Input(placeholder="Valid days (0 = never)", id="days", value="0")
            yield Static("Signature PIN check", markup=False)
            yield Select(
                [("Once per session", "Once per session"), ("Every use", "Every use")],
                value="Once per session",
                allow_blank=False,
                id="pin-policy",
            )
            for key, label in self.TOUCH_SLOTS:
                yield Static(f"Touch check, {label}", markup=False)
                yield Select(
                    [
                        ("On", "On"),
                        ("Cached (15 s)", "Cached (15 s)"),
                        ("Off", "Off"),
                    ],
                    value="On",
                    allow_blank=False,
                    id=f"touch-{key}",
                )
            yield Static(
                "GnuPG makes the keys inside the YubiKey. They never leave it.",
                classes="hint",
                markup=False,
            )
            yield Static("", classes="error", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Continue", id="continue", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#name", Input).focus()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "continue":
            self._continue()
            return
        self.dismiss(None)

    def _continue(self) -> None:
        name = self.query_one("#name", Input).value.strip()
        email = self.query_one("#email", Input).value.strip()
        days = self.query_one("#days", Input).value.strip()
        if not name or not email:
            self.query_one(".error", Static).update("Enter a name and an email.")
            return
        if not days.isdigit():
            self.query_one(".error", Static).update("Enter the days as a number.")
            return
        pin_policy = str(self.query_one("#pin-policy", Select).value)
        touch = tuple(
            str(self.query_one(f"#touch-{key}", Select).value)
            for key, _label in self.TOUCH_SLOTS
        )
        self.dismiss((name, email, days, pin_policy, *touch))

    def action_cancel(self) -> None:
        self.dismiss(None)


class OpenPgpConfirmScreen(ModalScreen[tuple[str, str] | None]):
    """Show the key details and collect both PINs."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, details: tuple[tuple[str, str], ...]) -> None:
        super().__init__()
        self.details = details

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Create this OpenPGP key?", markup=False)
            for label, value in self.details:
                yield Static(f"{label}: {value}", markup=False)
            yield Input(placeholder="User PIN", password=True, id="user-pin")
            yield Input(placeholder="Admin PIN", password=True, id="admin-pin")
            yield Static("", classes="error", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Create", id="create", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#user-pin", Input).focus()

    @on(Input.Submitted)
    def _submitted(self, event: Input.Submitted) -> None:
        self._create()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "create":
            self._create()
            return
        self.dismiss(None)

    def _create(self) -> None:
        user_pin = self.query_one("#user-pin", Input).value
        admin_pin = self.query_one("#admin-pin", Input).value
        if not user_pin or not admin_pin:
            self.query_one(".error", Static).update("Enter both PINs.")
            return
        self.dismiss((user_pin, admin_pin))

    def action_cancel(self) -> None:
        self.dismiss(None)


class NewPinScreen(ModalScreen[str | None]):
    """Ask for a new PIN twice."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, label: str) -> None:
        super().__init__()
        self.label = label

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.label, markup=False)
            yield Input(password=True, placeholder="New PIN", id="pin")
            yield Input(password=True, placeholder="Repeat PIN", id="repeat")
            yield Static("", classes="error", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button("Save", id="save", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#pin", Input).focus()

    @on(Input.Submitted)
    def _submitted(self, event: Input.Submitted) -> None:
        self._save()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "save":
            self._save()
            return
        self.dismiss(None)

    def _save(self) -> None:
        pin = self.query_one("#pin", Input).value
        repeat = self.query_one("#repeat", Input).value
        if not pin:
            self.query_one(".error", Static).update("Enter a PIN.")
            return
        if pin != repeat:
            self.query_one(".error", Static).update("The PINs do not match.")
            return
        self.dismiss(pin)

    def action_cancel(self) -> None:
        self.dismiss(None)


class PinScreen(SecretScreen):
    """Ask for the hidden value that guards passkey management."""

    def __init__(self, label: str = "FIDO2 PIN") -> None:
        super().__init__(label)


class OathPasswordScreen(SecretScreen):
    """Ask for the hidden value that guards stored login accounts."""

    def __init__(self, label: str = "OATH password") -> None:
        super().__init__(label)


class KeyPolicyScreen(ModalScreen[tuple[str | None, str | None] | None]):
    """Choose the PIN and touch policy for a key."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(
        self,
        purpose: str,
        pin_label: str,
        pin_labels: tuple[str, ...],
        touch_labels: tuple[str, ...],
        *,
        title: str | None = None,
        action_label: str = "Generate",
        action_id: str = "generate",
        pin_policy: str | None = None,
        touch_policy: str | None = None,
        hint: str = "",
    ) -> None:
        super().__init__()
        self.purpose = purpose
        self.pin_label = pin_label
        self.pin_labels = pin_labels
        self.touch_labels = touch_labels
        self.title_text = title or f"New P-384 key in {purpose}"
        self.action_label = action_label
        self.action_id = action_id
        self.pin_policy = pin_policy or (pin_labels[0] if pin_labels else None)
        self.touch_policy = touch_policy or (touch_labels[0] if touch_labels else None)
        self.hint = hint

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, markup=False)
            if self.pin_labels:
                yield Static(self.pin_label, markup=False)
                yield Select(
                    [(label, label) for label in self.pin_labels],
                    value=self.pin_policy,
                    allow_blank=False,
                    id="pin-policy",
                )
            if self.touch_labels:
                yield Static("Touch check", markup=False)
                yield Select(
                    [(label, label) for label in self.touch_labels],
                    value=self.touch_policy,
                    allow_blank=False,
                    id="touch-policy",
                )
            if self.hint:
                yield Static(self.hint, classes="hint", markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Cancel", id="cancel")
                yield Button(self.action_label, id=self.action_id, variant="primary")

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == self.action_id:
            self._accept()
        else:
            self.dismiss(None)

    def _accept(self) -> None:
        pin = (
            str(self.query_one("#pin-policy", Select).value)
            if self.pin_labels
            else None
        )
        touch = (
            str(self.query_one("#touch-policy", Select).value)
            if self.touch_labels
            else None
        )
        self.dismiss((pin, touch))

    def action_cancel(self) -> None:
        self.dismiss(None)


class SetupSummaryScreen(ModalScreen[None]):
    """Show the new secrets one time, with a copy button."""

    BINDINGS = [("escape", "close", "Close")]

    WARNINGS = MappingProxyType(
        {
            "PIV": (
                "The app does not save these values. Keep them offline, for "
                "example in a password manager or on paper in a safe. If you "
                "lose the PUK, a blocked PIN cannot be reset. If you lose the "
                "management key, you cannot generate or delete keys."
            ),
            "OpenPGP": (
                "The app does not save this value. Keep it offline, for example "
                "in a password manager or on paper in a safe. If you lose the "
                "admin PIN, you cannot change keys or PINs."
            ),
        }
    )

    def __init__(self, store: str, values: tuple[tuple[str, str], ...]) -> None:
        super().__init__()
        self.store = store
        self.values = values
        self.body = "\n".join(f"{label}: {value}" for label, value in values)

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog scroll-dialog"):
            yield Static(
                f"{self.store} is set up. Copy the values below now.",
                markup=False,
            )
            yield Static(self.WARNINGS[self.store], classes="warning", markup=False)
            with VerticalScroll(classes="key"):
                yield Static(self.body, markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Close", id="close")
                yield Button("Copy", id="copy", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#copy", Button).focus()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "copy":
            self.app.copy_text(self.body)
            return
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class PublicKeyScreen(ModalScreen[None]):
    """Show a public key with a copy button."""

    BINDINGS = [("escape", "close", "Close")]

    def __init__(self, purpose: str, pem: str) -> None:
        super().__init__()
        self.purpose = purpose
        self.pem = pem

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog scroll-dialog"):
            yield Static(f"{self.purpose} public key", markup=False)
            with VerticalScroll(classes="key"):
                yield Static(self.pem, markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Close", id="close")
                yield Button("Copy", id="copy", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#copy", Button).focus()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "copy":
            self.app.copy_text(self.pem)
            return
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class MessageScreen(ModalScreen[None]):
    """Show text that must stay readable, with an optional copy button."""

    BINDINGS = [("escape", "close", "Close")]

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self.title_text = title
        self.body = body

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog scroll-dialog"):
            yield Static(self.title_text, markup=False)
            with VerticalScroll(classes="key"):
                yield Static(self.body, markup=False)
            with Horizontal(classes="buttons"):
                yield Button("Close", id="close")
                yield Button("Copy", id="copy", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#copy", Button).focus()

    @on(Button.Pressed)
    def _pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "copy":
            self.app.copy_text(self.body)
            return
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)


class OathAccountScreen(ModalScreen[CredentialData | None]):
    """Parse an otpauth link into a new login entry."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static("Add an OATH account from an otpauth:// link.", markup=False)
            yield Input(
                placeholder="otpauth://totp/Issuer:account?secret=...",
                password=True,
                id="uri",
            )
            yield Static("", classes="error", markup=False)

    def on_mount(self) -> None:
        self.query_one(Input).focus()

    @on(Input.Submitted)
    def _submitted(self, event: Input.Submitted) -> None:
        try:
            data = CredentialData.parse_uri(event.value)
        except KeyError, ValueError:
            self.query_one(".error", Static).update("The otpauth link is not valid.")
        else:
            self.dismiss(data)

    def action_cancel(self) -> None:
        self.dismiss(None)
