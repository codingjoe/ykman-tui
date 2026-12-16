import asyncio
import time
from functools import partial

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal
from textual.timer import Timer
from textual.widgets import (
    DataTable,
    Footer,
    Select,
    Static,
    TabbedContent,
    TabPane,
)
from yubikit.oath import CredentialData

from . import clipboard
from .device import DeviceEntry, DeviceId, DeviceService, TabData
from .gpg import Gpg
from .screens import (
    ConfirmScreen,
    KeyPolicyScreen,
    MessageScreen,
    NewOpenPgpKeyScreen,
    NewPinScreen,
    OathAccountScreen,
    OathPasswordScreen,
    OpenPgpConfirmScreen,
    PinScreen,
    PublicKeyScreen,
    SecretScreen,
    SetupSummaryScreen,
)
from .tabs import (
    DeviceTab,
    FidoTab,
    OathTab,
    OpenPgpTab,
    OtpTab,
    PivTab,
    TabPanel,
)


class YkmanTui(App):
    """Inspect and manage the selected YubiKey."""

    NO_DEVICE = "__none__"
    NO_DEVICE_LABEL = "No YubiKey detected"
    SCANNING_LABEL = "Scanning for YubiKeys…"
    TAB_IDS = ("device", "otp", "fido2", "piv", "oath", "openpgp")
    TOTP_PERIOD_SECS = 30
    HOTPLUG_POLL_SECS = 2
    CSS_PATH = "app.tcss"
    TITLE = "ykman-tui"
    OPENPGP_PIN_POLICY_CHOICES = tuple(DeviceService.OPENPGP_PIN_POLICY_LABELS.values())
    OPENPGP_TOUCH_POLICY_CHOICES = tuple(
        label
        for policy, label in DeviceService.OPENPGP_TOUCH_POLICY_LABELS.items()
        if not policy.is_fixed
    )
    BINDINGS = [
        ("q", "quit", "Quit"),
        ("r", "reload_tab", "Reload"),
        Binding("1", "show_tab('device')", "Device", show=False),
        Binding("2", "show_tab('otp')", "OTP", show=False),
        Binding("3", "show_tab('fido2')", "FIDO2", show=False),
        Binding("4", "show_tab('piv')", "PIV", show=False),
        Binding("5", "show_tab('oath')", "OATH", show=False),
        Binding("6", "show_tab('openpgp')", "OpenPGP", show=False),
        ("y", "copy_serial", "Copy serial number"),
        ("k", "public_key", "Public key"),
        ("n", "new_key", "New key"),
        ("e", "update_policy", "Update policy"),
        ("t", "setup_store", "Set up store"),
        ("R", "reset_store", "Reset store"),
        ("a", "add_account", "Add account"),
        ("c", "show_code", "Show code"),
        ("p", "unlock", "Unlock"),
        ("s", "swap_slots", "Swap slots"),
        ("x", "delete_item", "Delete"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.service = DeviceService()
        self.devices: dict[DeviceId, DeviceEntry] = {}
        self.current_device_id: DeviceId | None = None
        self.active_tab = "device"
        self.fido_pins: dict[DeviceId, str] = {}
        self.oath_secrets: dict[DeviceId, bytes] = {}
        self.oath_locked: dict[DeviceId, bool] = {}
        self._generation = 0
        self._last_scan_hash: int | None = None
        self._scanning = False
        self._polling_devices = False
        self._state_failure_reported = False
        self._oath_timer: Timer | None = None
        self._fido_prompted = False
        self._writing = False

    def compose(self) -> ComposeResult:
        yield Horizontal(
            Select(
                [(self.SCANNING_LABEL, self.NO_DEVICE)],
                value=self.NO_DEVICE,
                allow_blank=False,
                id="device-select",
                disabled=True,
            ),
            Static("Scanning for YubiKeys…", id="device-summary", markup=False),
            id="device-row",
        )
        with TabbedContent(initial="device", id="tabs"):
            with TabPane("1 Device", id="device"):
                yield DeviceTab()
            with TabPane("2 OTP", id="otp"):
                yield OtpTab()
            with TabPane("3 FIDO2", id="fido2"):
                yield FidoTab()
            with TabPane("4 PIV", id="piv"):
                yield PivTab()
            with TabPane("5 OATH", id="oath"):
                yield OathTab()
            with TabPane("6 OpenPGP", id="openpgp"):
                yield OpenPgpTab()
        yield Footer(show_command_palette=False)

    def on_mount(self) -> None:
        self.query_one("#device-select", Select).focus()
        self._scan_devices()
        self.set_interval(self.HOTPLUG_POLL_SECS, self._poll_devices)

    @on(TabbedContent.TabActivated, "#tabs")
    def _tab_activated(self, event: TabbedContent.TabActivated) -> None:
        tab_id = event.pane.id or "device"
        if tab_id == "fido2" and self.active_tab != "fido2":
            self._fido_prompted = False
        self.active_tab = tab_id
        event.pane.query_one(DataTable).focus()
        self.refresh_bindings()
        self._schedule_oath_reload()
        self._load_active_tab()

    @on(Select.Changed, "#device-select")
    def _device_selected(self, event: Select.Changed) -> None:
        value = event.value
        if not isinstance(value, int | str) or value == self.NO_DEVICE:
            return
        if value == self.current_device_id:
            return
        self.current_device_id = value
        self._fido_prompted = False
        self._generation += 1
        self._update_summary()
        self._clear_tabs()
        self._schedule_oath_reload()
        self._load_active_tab()

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        match action:
            case "copy_serial":
                return self.active_tab == "device"
            case "public_key" | "setup_store" | "reset_store":
                return self.active_tab in {"piv", "openpgp"}
            case "new_key":
                return self.active_tab in {"piv", "openpgp"}
            case "update_policy":
                return self.active_tab == "openpgp"
            case "add_account" | "show_code":
                return self.active_tab == "oath"
            case "swap_slots":
                return self.active_tab == "otp"
            case "unlock":
                return self.active_tab in {"oath", "fido2"}
            case "delete_item":
                return self.active_tab in {"otp", "oath", "fido2", "piv", "openpgp"}
        return True

    def action_show_tab(self, tab_id: str) -> None:
        self.query_one(TabbedContent).active = tab_id

    def action_reload_tab(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        self._load(self.active_tab, device_id)

    def copy_text(self, text: str) -> None:
        """Copy text to the system clipboard and tell the user."""
        if clipboard.copy_text(text):
            self.notify("Copied.")
            return
        self.copy_to_clipboard(text)
        self.notify("Copied to the terminal clipboard.")

    def action_new_key(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        if self.active_tab == "openpgp":
            tab = self._get_tab("openpgp")
            if any(
                "No key" not in tab.row_values(str(row_key.value))
                for row_key in tab.table.rows
            ):
                self.notify(
                    "The card already has keys. Delete them first with x.",
                    severity="warning",
                )
                return
            self.push_screen(
                NewOpenPgpKeyScreen(),
                partial(self._openpgp_key_entered, device_id),
            )
            return
        if (purpose := self._get_selected_row_key()) is None:
            self.notify("Select a slot first.", severity="warning")
            return
        values = self._get_tab(self.active_tab).row_values(purpose)
        if "No key" not in values:
            self.notify("This slot already holds a key.", severity="warning")
            return
        self.push_screen(
            KeyPolicyScreen(
                purpose,
                "PIN check",
                ("Once", "Always", "Never"),
                ("Always", "Cached (15 s)", "Never"),
            ),
            partial(self._policies_chosen, device_id, purpose),
        )

    def action_update_policy(self) -> None:
        if (device_id := self.current_device_id) and (
            purpose := self._get_selected_row_key()
        ):
            values = self._get_tab("openpgp").row_values(purpose)
            pin_policy, touch_policy = values[3], values[4]
            pin_editable = pin_policy in self.OPENPGP_PIN_POLICY_CHOICES
            touch_editable = touch_policy in self.OPENPGP_TOUCH_POLICY_CHOICES
            if pin_editable or touch_editable:
                self.push_screen(
                    KeyPolicyScreen(
                        purpose,
                        "PIN check",
                        self.OPENPGP_PIN_POLICY_CHOICES if pin_editable else (),
                        self.OPENPGP_TOUCH_POLICY_CHOICES if touch_editable else (),
                        title=f"Update {purpose} key policy",
                        action_label="Save",
                        action_id="save",
                        pin_policy=pin_policy if pin_editable else None,
                        touch_policy=touch_policy if touch_editable else None,
                        hint=(
                            ""
                            if touch_editable
                            else "The touch policy is fixed and cannot be changed."
                        ),
                    ),
                    partial(self._update_policy_chosen, device_id, purpose),
                )

    def _openpgp_key_entered(
        self,
        device_id: DeviceId,
        values: tuple[str, str, str, str, str, str, str] | None,
    ) -> None:
        if values is None:
            return
        name, email, days, pin_policy, *touch = values
        details = (
            ("Slots", "Signature, Decryption, Authentication"),
            ("Name", name),
            ("Email", email),
            ("Valid days", days),
            ("Signature PIN check", pin_policy),
            ("Touch check, Signature", touch[0]),
            ("Touch check, Decryption", touch[1]),
            ("Touch check, Authentication", touch[2]),
        )
        self.push_screen(
            OpenPgpConfirmScreen(details),
            partial(
                self._openpgp_key_confirmed,
                device_id,
                name,
                email,
                days,
                pin_policy,
                tuple(touch),
            ),
        )

    def _openpgp_key_confirmed(
        self,
        device_id: DeviceId,
        name: str,
        email: str,
        days: str,
        pin_policy: str,
        touch: tuple[str, str, str],
        pins: tuple[str, str] | None,
    ) -> None:
        if pins:
            self._create_openpgp_key(
                device_id, name, email, days, pin_policy, touch, *pins
            )

    @work(exclusive=True, group="store")
    async def _create_openpgp_key(
        self,
        device_id: DeviceId,
        name: str,
        email: str,
        days: str,
        pin_policy: str,
        touch: tuple[str, str, str],
        user_pin: str,
        admin_pin: str,
    ) -> None:
        self._writing = True
        try:
            try:
                await asyncio.to_thread(
                    self.service.openpgp_prepare, device_id, user_pin, admin_pin
                )
                await asyncio.to_thread(
                    Gpg().create, name, email, days, user_pin, admin_pin
                )
            except Exception as error:
                self.push_screen(MessageScreen("No key reached the card", str(error)))
                return
            try:
                await asyncio.to_thread(
                    self.service.openpgp_apply_policies,
                    device_id,
                    admin_pin,
                    pin_policy,
                    dict(zip(("sign", "encr", "auth"), touch, strict=True)),
                )
            except Exception as error:
                self._notify_error(error)
                return
            self.notify("OpenPGP key created.")
            if device_id == self.current_device_id:
                self._load("openpgp", device_id)
        finally:
            self._writing = False

    def _policies_chosen(
        self,
        device_id: DeviceId,
        purpose: str,
        policies: tuple[str, str] | None,
    ) -> None:
        if policies is None:
            return
        pin_policy, touch_policy = policies
        self.push_screen(
            SecretScreen("PIV management key (hex)"),
            partial(
                self._management_key_entered,
                device_id,
                purpose,
                pin_policy,
                touch_policy,
            ),
        )

    def _management_key_entered(
        self,
        device_id: DeviceId,
        purpose: str,
        pin_policy: str,
        touch_policy: str,
        management_key: str | None,
    ) -> None:
        if management_key:
            self._generate_piv_key(
                device_id, purpose, management_key, pin_policy, touch_policy
            )

    def _update_policy_chosen(
        self,
        device_id: DeviceId,
        purpose: str,
        policies: tuple[str | None, str | None] | None,
    ) -> None:
        if policies:
            pin_policy, touch_policy = policies
            self.push_screen(
                SecretScreen("OpenPGP admin PIN"),
                partial(
                    self._update_policy_admin_pin_entered,
                    device_id,
                    purpose,
                    pin_policy,
                    touch_policy,
                ),
            )

    def _update_policy_admin_pin_entered(
        self,
        device_id: DeviceId,
        purpose: str,
        pin_policy: str | None,
        touch_policy: str | None,
        admin_pin: str | None,
    ) -> None:
        if admin_pin:
            self._update_openpgp_policy(
                device_id, purpose, admin_pin, pin_policy, touch_policy
            )

    def action_public_key(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        if self._get_selected_row_key() is None:
            self.notify("Select a slot first.", severity="warning")
            return
        self._show_public_key(device_id)

    def action_copy_serial(self) -> None:
        if (entry := self.devices.get(self.current_device_id)) is None or (
            entry.serial is None
        ):
            self.notify("No serial number available.", severity="warning")
            return
        self.copy_text(str(entry.serial))

    def action_add_account(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        if (
            self.oath_locked.get(device_id, False)
            and device_id not in self.oath_secrets
        ):
            self.notify("Unlock OATH first with p.", severity="warning")
            return
        self.push_screen(OathAccountScreen(), partial(self._account_entered, device_id))

    def action_show_code(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        if (credential := self._get_selected_row_key()) is None:
            self.notify("Select an OATH account first.", severity="warning")
            return
        self._calculate_code(device_id, credential)

    def action_unlock(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        entry = self.devices.get(device_id)
        match self.active_tab:
            case "oath":
                label = f"OATH password for {entry.label}" if entry else "OATH password"
                self.push_screen(
                    OathPasswordScreen(label),
                    partial(self._oath_password_entered, device_id),
                )
            case "fido2":
                label = f"FIDO2 PIN for {entry.label}" if entry else "FIDO2 PIN"
                self.push_screen(
                    PinScreen(label), partial(self._pin_entered, device_id)
                )

    def action_swap_slots(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        self.push_screen(
            ConfirmScreen("Swap OTP slot 1 and slot 2?"),
            partial(self._swap_confirmed, device_id),
        )

    def _store_name(self) -> str:
        return {"piv": "PIV", "openpgp": "OpenPGP"}[self.active_tab]

    def action_reset_store(self) -> None:
        if device_id := self.current_device_id:
            store = self._store_name()
            self.push_screen(
                ConfirmScreen(
                    f"Reset {store}? Every key and certificate in it is deleted.",
                    f"factory reset {store}",
                ),
                partial(self._reset_confirmed, device_id, self.active_tab, store),
            )

    def _reset_confirmed(
        self, device_id: DeviceId, tab_id: str, store: str, confirmed: bool
    ) -> None:
        if confirmed:
            self._reset_store(device_id, tab_id, store)

    def action_setup_store(self) -> None:
        if device_id := self.current_device_id:
            store = self._store_name()
            self.push_screen(
                ConfirmScreen(
                    f"Set up {store}? This sets new PINs. Run it right after a reset.",
                    f"set up {store}",
                ),
                partial(self._setup_confirmed, device_id, self.active_tab, store),
            )

    def _setup_confirmed(
        self, device_id: DeviceId, tab_id: str, store: str, confirmed: bool
    ) -> None:
        if confirmed:
            self._start_setup(device_id, tab_id, store)

    def _start_setup(self, device_id: DeviceId, tab_id: str, store: str) -> None:
        self.push_screen(
            NewPinScreen(self._pin_label(tab_id)),
            partial(self._new_pin_entered, device_id, tab_id, store),
        )

    @staticmethod
    def _pin_label(tab_id: str) -> str:
        if tab_id == "piv":
            return "New PIV PIN (6 to 8 digits)"
        return "New OpenPGP user PIN (6 or more characters)"

    def _new_pin_entered(
        self, device_id: DeviceId, tab_id: str, store: str, pin: str | None
    ) -> None:
        if pin:
            self._setup_store(device_id, tab_id, store, pin)

    def _oath_password_entered(self, device_id: DeviceId, password: str | None) -> None:
        if password:
            self._unlock_oath(device_id, password)

    def _pin_entered(self, device_id: DeviceId, pin: str | None) -> None:
        if pin:
            self._unlock_fido(device_id, pin)

    @work(exclusive=True, group="store")
    async def _reset_store(self, device_id: DeviceId, tab_id: str, store: str) -> None:
        try:
            if tab_id == "piv":
                await asyncio.to_thread(self.service.piv_reset, device_id)
            else:
                await asyncio.to_thread(self.service.openpgp_reset, device_id)
        except Exception as error:
            self._notify_error(error)
            return
        self.notify(f"{store} reset.")
        if device_id == self.current_device_id:
            self._load(tab_id, device_id)
        self._start_setup(device_id, tab_id, store)

    @work(exclusive=True, group="store")
    async def _setup_store(
        self, device_id: DeviceId, tab_id: str, store: str, pin: str
    ) -> None:
        try:
            if tab_id == "piv":
                values = await asyncio.to_thread(self.service.piv_setup, device_id, pin)
            else:
                values = await asyncio.to_thread(
                    self.service.openpgp_setup, device_id, pin
                )
        except Exception as error:
            self._notify_error(error)
            return
        if device_id == self.current_device_id:
            self._load(tab_id, device_id)
        self.push_screen(SetupSummaryScreen(store, values))

    def action_delete_item(self) -> None:
        if (device_id := self.current_device_id) is None:
            self.notify("No YubiKey selected.", severity="warning")
            return
        match self.active_tab:
            case "otp":
                self._delete_otp_item(device_id)
            case "oath":
                self._delete_oath_item(device_id)
            case "fido2":
                self._delete_fido_item(device_id)
            case "piv":
                self._delete_piv_item(device_id)
            case "openpgp":
                self._delete_openpgp_item(device_id)

    def _delete_otp_item(self, device_id: DeviceId) -> None:
        if (slot := self._get_selected_row_key()) is None:
            self.notify("Select an OTP slot first.", severity="warning")
            return
        self.push_screen(
            ConfirmScreen(
                "Delete the selected OTP slot? This is permanent.",
                f"Slot {slot}",
            ),
            partial(self._otp_delete_confirmed, device_id, slot),
        )

    def _delete_oath_item(self, device_id: DeviceId) -> None:
        if (credential := self._get_selected_row_key()) is None:
            self.notify("Select an OATH account first.", severity="warning")
            return
        values = self._get_tab("oath").row_values(credential)
        phrase = values[1] if not values[0] else f"{values[0]}: {values[1]}"
        self.push_screen(
            ConfirmScreen(
                "Delete the selected OATH account? This is permanent.",
                phrase,
            ),
            partial(self._oath_delete_confirmed, device_id, credential),
        )

    def _delete_fido_item(self, device_id: DeviceId) -> None:
        if (pin := self.fido_pins.get(device_id)) is None:
            self.notify(
                "Press p and enter the FIDO2 PIN first.",
                severity="warning",
            )
            return
        if (credential := self._get_selected_row_key()) is None:
            self.notify("Select a passkey first.", severity="warning")
            return
        website, user_name = self._get_tab("fido2").row_values(credential)[:2]
        self.push_screen(
            ConfirmScreen(
                "Delete the selected passkey? This is permanent.\n\n"
                f"Website: {website}\n"
                f"User name: {user_name}\n"
                f"Passkey ID: {credential}",
                f"{user_name}@{website}",
            ),
            partial(self._fido_delete_confirmed, device_id, pin, credential),
        )

    def _delete_piv_item(self, device_id: DeviceId) -> None:
        if (purpose := self._get_selected_row_key()) is None:
            self.notify("Select a slot first.", severity="warning")
            return
        values = self._get_tab("piv").row_values(purpose)
        if values[1] == "N/A" and "No key" in values:
            self.notify("This slot has no key.", severity="warning")
            return
        phrase = values[1] if values[1] != "N/A" else purpose
        self.push_screen(
            ConfirmScreen(
                "Delete the PIV key and certificate? This is permanent.",
                phrase,
            ),
            partial(self._piv_delete_confirmed, device_id, purpose),
        )

    def _delete_openpgp_item(self, device_id: DeviceId) -> None:
        if (purpose := self._get_selected_row_key()) is None:
            self.notify("Select a slot first.", severity="warning")
            return
        values = self._get_tab("openpgp").row_values(purpose)
        if "No key" in values:
            self.notify("This slot has no key.", severity="warning")
            return
        self.push_screen(
            ConfirmScreen(
                "Delete the OpenPGP key? This is permanent.",
                purpose,
            ),
            partial(self._openpgp_delete_confirmed, device_id, purpose),
        )

    def _piv_delete_confirmed(
        self, device_id: DeviceId, purpose: str, confirmed: bool
    ) -> None:
        if confirmed:
            self.push_screen(
                SecretScreen("PIV management key (hex)"),
                partial(self._delete_management_key_entered, device_id, purpose),
            )

    def _openpgp_delete_confirmed(
        self, device_id: DeviceId, purpose: str, confirmed: bool
    ) -> None:
        if confirmed:
            self.push_screen(
                SecretScreen("OpenPGP admin PIN"),
                partial(self._delete_admin_pin_entered, device_id, purpose),
            )

    def _delete_management_key_entered(
        self, device_id: DeviceId, purpose: str, management_key: str | None
    ) -> None:
        if management_key:
            self._delete_piv_key(device_id, purpose, management_key)

    def _delete_admin_pin_entered(
        self, device_id: DeviceId, purpose: str, admin_pin: str | None
    ) -> None:
        if admin_pin:
            self._delete_openpgp_key(device_id, purpose, admin_pin)

    def _otp_delete_confirmed(
        self, device_id: DeviceId, slot: str, confirmed: bool
    ) -> None:
        if confirmed:
            self._delete_otp(device_id, int(slot))

    def _oath_delete_confirmed(
        self, device_id: DeviceId, credential: str, confirmed: bool
    ) -> None:
        if confirmed:
            self._delete_oath(device_id, credential)

    def _fido_delete_confirmed(
        self, device_id: DeviceId, pin: str, credential: str, confirmed: bool
    ) -> None:
        if confirmed:
            self._delete_fido(device_id, pin, credential)

    def _get_selected_row_key(self) -> str | None:
        return self._get_tab(self.active_tab).selected_row_key

    def _update_summary(self) -> None:
        summary = self.query_one("#device-summary", Static)
        entry = self.devices.get(self.current_device_id)
        if entry is None:
            summary.update("No YubiKey detected.")
            return
        serial = entry.serial if entry.serial is not None else "N/A"
        summary.update(
            f"Firmware {entry.firmware} · {entry.form_factor} · "
            f"Serial {serial} · Applications: {len(entry.enabled)}"
        )

    def _clear_tabs(self) -> None:
        for tab_id in self.TAB_IDS:
            self._get_tab(tab_id).reset()

    def _get_tab(self, tab_id: str) -> TabPanel:
        return self.query_one(f"#{tab_id}").query_one(TabPanel)

    def _load_active_tab(self) -> None:
        if (device_id := self.current_device_id) is not None:
            self._load(self.active_tab, device_id)

    def _maybe_prompt_fido_pin(self, data: TabData) -> None:
        if (
            (device_id := self.current_device_id) is None
            or device_id in self.fido_pins
            or not data.requires_pin
            or self.active_tab != "fido2"
            or self._fido_prompted
            or len(self.screen_stack) != 1
        ):
            return
        self._fido_prompted = True
        self.action_unlock()

    def _apply_devices(self, entries: tuple[DeviceEntry, ...]) -> None:
        self.devices = {entry.device_id: entry for entry in entries}
        present = set(self.devices)
        self.fido_pins = {
            device_id: value
            for device_id, value in self.fido_pins.items()
            if device_id in present
        }
        self.oath_secrets = {
            device_id: value
            for device_id, value in self.oath_secrets.items()
            if device_id in present
        }
        self.oath_locked = {
            device_id: value
            for device_id, value in self.oath_locked.items()
            if device_id in present
        }
        select = self.query_one("#device-select", Select)
        options = [(entry.label, entry.device_id) for entry in entries]
        if self.current_device_id in self.devices:
            options.sort(key=lambda option: option[1] != self.current_device_id)
        select.set_options(options or [(self.NO_DEVICE_LABEL, self.NO_DEVICE)])
        select.disabled = not entries
        if entries:
            self._update_summary()
            if self.current_device_id in self.devices:
                self._generation += 1
                self._clear_tabs()
                self._load_active_tab()
            return
        self.current_device_id = None
        self._generation += 1
        self._schedule_oath_reload()
        self._update_summary()
        self._clear_tabs()

    def _schedule_oath_reload(self) -> None:
        if self._oath_timer is not None:
            self._oath_timer.stop()
            self._oath_timer = None
        if self.active_tab == "oath" and self.current_device_id is not None:
            period_secs = self.TOTP_PERIOD_SECS
            self._oath_timer = self.set_timer(
                period_secs - time.time() % period_secs, self._reload_oath_codes
            )

    def _reload_oath_codes(self) -> None:
        self._schedule_oath_reload()
        if (
            self.active_tab == "oath"
            and (device_id := self.current_device_id) is not None
        ):
            self._load("oath", device_id)

    def _poll_devices(self) -> None:
        if self._writing:
            return
        if not self._scanning and not self._polling_devices:
            self._check_devices()

    def _format_error(self, error: Exception) -> str:
        return str(error) or type(error).__name__

    def _notify_error(self, error: Exception) -> None:
        self.notify(self._format_error(error), severity="error", markup=False)

    @work(group="poll")
    async def _check_devices(self) -> None:
        self._polling_devices = True
        try:
            if self._scanning:
                return
            state = await asyncio.to_thread(self.service.state_hash)
            self._state_failure_reported = False
            if state != self._last_scan_hash and not self._scanning:
                self._scan_devices()
        except Exception as error:
            if not self._state_failure_reported:
                self._notify_error(error)
                self._state_failure_reported = True
        finally:
            self._polling_devices = False

    @work(exclusive=True, group="scan")
    async def _scan_devices(self) -> None:
        if self._scanning:
            return
        self._scanning = True
        select = self.query_one("#device-select", Select)
        select.disabled = True
        try:
            state = await asyncio.to_thread(self.service.state_hash)
            self._last_scan_hash = state
            entries = await asyncio.to_thread(self.service.scan)
        except Exception as error:
            self._notify_error(error)
            if not self.devices:
                select.set_options([(self.NO_DEVICE_LABEL, self.NO_DEVICE)])
                self.query_one("#device-summary", Static).update(
                    "No YubiKey detected. Scanning..."
                )
        else:
            self._apply_devices(entries)
        finally:
            self._scanning = False
            select.disabled = not bool(self.devices)
            self.refresh_bindings()

    @work(exclusive=True, group="key")
    async def _show_public_key(self, device_id: DeviceId) -> None:
        if (purpose := self._get_selected_row_key()) is None:
            return
        try:
            match self.active_tab:
                case "piv":
                    pem = await asyncio.to_thread(
                        self.service.piv_public_key, device_id, purpose
                    )
                case "openpgp":
                    pem = await asyncio.to_thread(
                        self.service.openpgp_public_key, device_id, purpose
                    )
                case _:
                    return
        except Exception as error:
            self._notify_error(error)
            return
        self.push_screen(PublicKeyScreen(purpose, pem))

    @work(exclusive=True, group="key")
    async def _generate_piv_key(
        self,
        device_id: DeviceId,
        purpose: str,
        management_key: str,
        pin_policy: str,
        touch_policy: str,
    ) -> None:
        try:
            await asyncio.to_thread(
                self.service.piv_generate_key,
                device_id,
                purpose,
                management_key,
                pin_policy,
                touch_policy,
            )
        except Exception as error:
            self._notify_error(error)
            return
        self.notify("P-384 key generated.")
        if device_id == self.current_device_id:
            self._load("piv", device_id)

    @work(exclusive=True, group="load")
    async def _load(self, tab_id: str, device_id: DeviceId) -> None:
        tab = self._get_tab(tab_id)
        tab.show_loading()
        generation = self._generation
        try:
            data = await asyncio.to_thread(self._read_tab, tab_id, device_id)
        except Exception as error:
            if generation == self._generation and device_id == self.current_device_id:
                tab.show_error(self._format_error(error))
            return
        if data is None:
            return
        if generation != self._generation or device_id != self.current_device_id:
            return
        if tab_id == "oath":
            self.oath_locked[device_id] = data.locked
        tab.show_data(data)
        if tab_id == "fido2":
            self._maybe_prompt_fido_pin(data)

    def _read_tab(self, tab_id: str, device_id: DeviceId) -> TabData | None:
        match tab_id:
            case "device":
                return self.service.overview(device_id)
            case "otp":
                return self.service.otp(device_id)
            case "fido2":
                return self.service.fido(device_id, self.fido_pins.get(device_id))
            case "piv":
                return self.service.piv(device_id)
            case "oath":
                return self.service.oath(device_id, self.oath_secrets.get(device_id))
            case "openpgp":
                return self.service.openpgp(device_id)
            case _:
                return None

    @work(exclusive=True, group="unlock")
    async def _unlock_oath(self, device_id: DeviceId, password: str) -> None:
        try:
            derived = await asyncio.to_thread(
                self.service.oath_unlock, device_id, password
            )
        except Exception as error:
            self._notify_error(error)
        else:
            self.oath_secrets[device_id] = derived
            self.notify("OATH unlocked.")
            if device_id == self.current_device_id:
                self._load("oath", device_id)

    @work(exclusive=True, group="unlock")
    async def _unlock_fido(self, device_id: DeviceId, pin: str) -> None:
        try:
            await asyncio.to_thread(self.service.fido, device_id, pin)
        except Exception as error:
            self._notify_error(error)
        else:
            self.fido_pins[device_id] = pin
            self.notify("Passkey list unlocked.")
            if device_id == self.current_device_id:
                self._load("fido2", device_id)

    @work(exclusive=True, group="action")
    async def _add_account(
        self, device_id: DeviceId, data: CredentialData, oath_key: bytes | None
    ) -> None:
        try:
            await asyncio.to_thread(self.service.oath_add, device_id, data, oath_key)
        except Exception as error:
            self._notify_error(error)
        else:
            self.notify("OATH account added.")
            if device_id == self.current_device_id:
                self._load("oath", device_id)

    @work(exclusive=True, group="action")
    async def _delete_piv_key(
        self, device_id: DeviceId, purpose: str, management_key: str
    ) -> None:
        try:
            await asyncio.to_thread(
                self.service.piv_delete_key, device_id, purpose, management_key
            )
        except Exception as error:
            self._notify_error(error)
            return
        self.notify("PIV key deleted.")
        if device_id == self.current_device_id:
            self._load("piv", device_id)

    @work(exclusive=True, group="action")
    async def _delete_openpgp_key(
        self, device_id: DeviceId, purpose: str, admin_pin: str
    ) -> None:
        try:
            await asyncio.to_thread(
                self.service.openpgp_delete_key, device_id, purpose, admin_pin
            )
        except Exception as error:
            self._notify_error(error)
            return
        self.notify("OpenPGP key deleted.")
        if device_id == self.current_device_id:
            self._load("openpgp", device_id)

    @work(exclusive=True, group="action")
    async def _update_openpgp_policy(
        self,
        device_id: DeviceId,
        purpose: str,
        admin_pin: str,
        pin_policy: str | None,
        touch_policy: str | None,
    ) -> None:
        try:
            await asyncio.to_thread(
                self.service.openpgp_update_policy,
                device_id,
                purpose,
                admin_pin,
                pin_policy,
                touch_policy,
            )
        except Exception as error:
            self._notify_error(error)
            return
        self.notify("OpenPGP policy updated.")
        if device_id == self.current_device_id:
            self._load("openpgp", device_id)

    @work(exclusive=True, group="action")
    async def _delete_otp(self, device_id: DeviceId, slot: int) -> None:
        try:
            await asyncio.to_thread(self.service.otp_delete, device_id, slot)
        except Exception as error:
            self._notify_error(error)
        else:
            self.notify("OTP slot deleted.")
            if device_id == self.current_device_id:
                self._load("otp", device_id)

    @work(exclusive=True, group="action")
    async def _swap_slots(self, device_id: DeviceId) -> None:
        try:
            await asyncio.to_thread(self.service.otp_swap, device_id)
        except Exception as error:
            self._notify_error(error)
        else:
            self.notify("OTP slots swapped.")
            if device_id == self.current_device_id:
                self._load("otp", device_id)

    @work(exclusive=True, group="action")
    async def _delete_oath(self, device_id: DeviceId, credential_id: str) -> None:
        try:
            await asyncio.to_thread(
                self.service.oath_delete,
                device_id,
                credential_id,
                self.oath_secrets.get(device_id),
            )
        except Exception as error:
            self._notify_error(error)
        else:
            self.notify("OATH account deleted.")
            if device_id == self.current_device_id:
                self._load("oath", device_id)

    @work(exclusive=True, group="action")
    async def _delete_fido(
        self, device_id: DeviceId, pin: str, credential_id: str
    ) -> None:
        try:
            await asyncio.to_thread(
                self.service.fido_delete, device_id, pin, credential_id
            )
        except Exception as error:
            self.fido_pins.pop(device_id, None)
            self._notify_error(error)
        else:
            self.notify("Passkey deleted.")
            if device_id == self.current_device_id:
                self._load("fido2", device_id)

    @work(exclusive=True, group="code")
    async def _calculate_code(self, device_id: DeviceId, credential_id: str) -> None:
        try:
            value, remaining_secs = await asyncio.to_thread(
                self.service.oath_code,
                device_id,
                credential_id,
                self.oath_secrets.get(device_id),
            )
        except Exception as error:
            self._notify_error(error)
        else:
            if device_id == self.current_device_id:
                self._get_tab("oath").update_code(credential_id, value, remaining_secs)
                self.notify(f"OATH code: {value}")
