import secrets
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2
from fido2.webauthn import PublicKeyCredentialDescriptor
from smartcard.Exceptions import CardConnectionException, NoCardException
from ykman.base import YkmanDevice
from ykman.device import list_all_devices, scan_devices
from ykman.oath import OathSession
from ykman.openpgp import get_openpgp_info, safe_reset
from ykman.otp import YubiOtpSession
from ykman.piv import PivSession, list_certificates
from yubikit import openpgp, piv, yubiotp
from yubikit.core import TRANSPORT, BadResponseError, NotSupportedError
from yubikit.core.fido import FidoConnection, SmartCardCtapDevice
from yubikit.core.otp import OtpConnection
from yubikit.core.smartcard import SW, ApduError, SmartCardConnection
from yubikit.management import CAPABILITY, DeviceInfo
from yubikit.oath import OATH_TYPE, CredentialData
from yubikit.support import get_name

from .ssh import SshKey

type DeviceId = int | str


class DeviceError(Exception):
    """Signal that a YubiKey operation failed."""

    SCAN_FAILED = "Could not scan for YubiKeys."
    OPEN_FAILED = "Could not open the YubiKey. Close other applications and retry."
    DISCONNECTED = "YubiKey disconnected."
    NOT_ENABLED = "{name} is not enabled on this YubiKey."
    NO_SLOT_KEY = "No key in this slot."
    PASSKEYS_UNSUPPORTED = "This YubiKey does not support passkeys."
    OATH_LOCKED = "OATH is locked. Press p to unlock."
    OATH_UNPROTECTED = "OATH has no password."
    OATH_REJECTED = "Wrong OATH password."
    OATH_ACCOUNT_MISSING = "OATH account not found."
    OATH_TOUCH_MISSING = "Touch the YubiKey to calculate the code."
    SLOT_TAKEN = "The slot already holds a key."
    DELETE_UNSUPPORTED = "Key deletion needs YubiKey firmware 5.7 or newer."
    NOT_FACTORY = "Reset the store first. The PINs are not at factory values."
    PIV_PIN_FORMAT = "The PIV PIN must have 6 to 8 digits."
    OPENPGP_PIN_FORMAT = "The OpenPGP PIN must have at least 6 characters."
    OPENPGP_PIN_POLICY_SIGNATURE_ONLY = (
        "The PIN policy applies only to the signature key."
    )


class FidoError(CtapError):
    """A CTAP error with a message for the user."""

    MESSAGES = {
        CtapError.ERR.PIN_INVALID: "Wrong PIN.",
        CtapError.ERR.PIN_BLOCKED: "FIDO2 PIN is blocked.",
        CtapError.ERR.PIN_AUTH_BLOCKED: (
            "FIDO2 authorization is blocked. Replug the YubiKey."
        ),
    }

    def __init__(self, error: CtapError) -> None:
        super().__init__(error.code)
        self.args = (self.MESSAGES.get(error.code, "FIDO2 operation failed."),)


@dataclass(frozen=True)
class DeviceEntry:
    """Describe one connected YubiKey."""

    device_id: DeviceId
    name: str
    serial: int | None
    firmware: str
    form_factor: str
    product_id: str
    transports: str
    enabled: tuple[str, ...]

    @property
    def label(self) -> str:
        serial = self.serial if self.serial is not None else "no serial"
        return f"{self.name} · {serial}"


@dataclass(frozen=True)
class TabData:
    """Carry the content and messages one application view shows."""

    summary: tuple[tuple[str, str], ...] = ()
    rows: tuple[tuple[str, ...], ...] = ()
    keys: tuple[str, ...] = ()
    locked: bool = False
    status: str = ""
    description: str = ""
    requires_pin: bool = False


@dataclass(frozen=True)
class FidoCredential:
    """Identify a passkey stored on the key."""

    rp_id: str
    user: str
    display_name: str
    credential_id: bytes
    protection: str = "Unknown"

    @staticmethod
    def decode_user_id(value: bytes) -> str:
        try:
            return value.decode()
        except UnicodeDecodeError:
            return value.hex()

    PROTECTION_LABELS = MappingProxyType(
        {1: "Not required", 2: "At sign-in", 3: "Always"}
    )

    @classmethod
    def format_protection(cls, value: int | None) -> str:
        if value is None:
            return "Unknown"
        return cls.PROTECTION_LABELS[value]


class DeviceService:
    """Provide data and management operations for connected YubiKeys."""

    OPEN_ERRORS = (OSError, ValueError, CardConnectionException, NoCardException)
    APPLICATIONS = (
        (CAPABILITY.OTP, "OTP"),
        (CAPABILITY.FIDO2, "FIDO2"),
        (CAPABILITY.PIV, "PIV"),
        (CAPABILITY.OATH, "OATH"),
        (CAPABILITY.OPENPGP, "OpenPGP"),
    )
    TRANSPORT_LABELS = MappingProxyType(
        {TRANSPORT.USB: "USB cable", TRANSPORT.NFC: "NFC (wireless)"}
    )
    FIDO_VERSION_LABELS = MappingProxyType(
        {
            "U2F_V2": "U2F (older)",
            "FIDO_2_0": "FIDO 2.0",
            "FIDO_2_1_PRE": "FIDO 2.1 (draft)",
        }
    )
    OATH_TYPE_LABELS = MappingProxyType(
        {
            OATH_TYPE.TOTP: "Time-based (TOTP)",
            OATH_TYPE.HOTP: "Counter-based (HOTP)",
        }
    )
    PIV_KEY_TYPE_LABELS = MappingProxyType(
        {
            piv.KEY_TYPE.ECCP256: "Elliptic curve P-256",
            piv.KEY_TYPE.ECCP384: "Elliptic curve P-384",
            piv.KEY_TYPE.RSA1024: "RSA 1024",
            piv.KEY_TYPE.RSA2048: "RSA 2048",
            piv.KEY_TYPE.RSA3072: "RSA 3072",
            piv.KEY_TYPE.RSA4096: "RSA 4096",
            piv.KEY_TYPE.ED25519: "Ed25519",
            piv.KEY_TYPE.X25519: "X25519",
        }
    )
    PIV_PIN_POLICY_LABELS = MappingProxyType(
        {
            piv.PIN_POLICY.DEFAULT: "Default",
            piv.PIN_POLICY.NEVER: "Never",
            piv.PIN_POLICY.ONCE: "Once",
            piv.PIN_POLICY.ALWAYS: "Always",
            piv.PIN_POLICY.MATCH_ONCE: "Once, matching",
            piv.PIN_POLICY.MATCH_ALWAYS: "Always, matching",
        }
    )
    PIV_TOUCH_POLICY_LABELS = MappingProxyType(
        {
            piv.TOUCH_POLICY.DEFAULT: "Default",
            piv.TOUCH_POLICY.NEVER: "Never",
            piv.TOUCH_POLICY.ALWAYS: "Always",
            piv.TOUCH_POLICY.CACHED: "Cached (15 s)",
        }
    )
    PIV_SLOT_LABELS = MappingProxyType(
        {
            piv.SLOT.AUTHENTICATION: "Authentication",
            piv.SLOT.SIGNATURE: "Signature",
            piv.SLOT.KEY_MANAGEMENT: "Key management",
            piv.SLOT.CARD_AUTH: "Card authentication",
            **{
                slot: f"Retired {slot.name.removeprefix('RETIRED')}"
                for slot in piv.SLOT
                if slot.name.startswith("RETIRED")
            },
        }
    )
    OPENPGP_KEY_LABELS = MappingProxyType(
        {
            openpgp.KEY_REF.SIG: "Signature key",
            openpgp.KEY_REF.DEC: "Decryption key",
            openpgp.KEY_REF.AUT: "Authentication key",
        }
    )
    OPENPGP_PURPOSE_LABELS = MappingProxyType(
        {
            openpgp.KEY_REF.SIG: "Signature",
            openpgp.KEY_REF.DEC: "Decryption",
            openpgp.KEY_REF.AUT: "Authentication",
        }
    )
    OPENPGP_PIN_POLICY_LABELS = MappingProxyType(
        {
            openpgp.PIN_POLICY.ONCE: "Once per session",
            openpgp.PIN_POLICY.ALWAYS: "Every use",
        }
    )
    OPENPGP_TOUCH_POLICY_LABELS = MappingProxyType(
        {
            openpgp.UIF.OFF: "Off",
            openpgp.UIF.ON: "On",
            openpgp.UIF.FIXED: "Fixed",
            openpgp.UIF.CACHED: "Cached (15 s)",
            openpgp.UIF.CACHED_FIXED: "Cached (15 s), fixed",
        }
    )
    OPENPGP_LABELS = MappingProxyType(
        {
            "OpenPGP version": "OpenPGP version",
            "Application version": "OpenPGP application version",
            "PIN tries remaining": "PIN tries left",
            "Reset code tries remaining": "Reset code tries left",
            "Admin PIN tries remaining": "Admin PIN tries left",
            "KDF enabled": "Strong PIN check (KDF)",
        }
    )
    MANAGEMENT_KEY_LABELS = MappingProxyType(
        {
            piv.MANAGEMENT_KEY_TYPE.TDES: "Triple DES",
            piv.MANAGEMENT_KEY_TYPE.AES128: "AES 128",
            piv.MANAGEMENT_KEY_TYPE.AES192: "AES 192",
            piv.MANAGEMENT_KEY_TYPE.AES256: "AES 256",
        }
    )

    @staticmethod
    def format_value(value: object) -> str:
        if isinstance(value, bool):
            return "Yes" if value else "No"
        return value.name if isinstance(value, Enum) else str(value)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._devices: dict[DeviceId, tuple[YkmanDevice, DeviceInfo]] = {}

    def _scan_locked(self) -> None:
        try:
            devices = list_all_devices()
        except Exception as error:
            raise DeviceError(DeviceError.SCAN_FAILED) from error
        self._devices = {
            self._identify(device, info): (device, info) for device, info in devices
        }

    def scan(self) -> tuple[DeviceEntry, ...]:
        """List the connected YubiKeys."""
        with self._lock:
            self._scan_locked()
            entries = (
                self._create_entry(device_id, device, info)
                for device_id, (device, info) in self._devices.items()
            )
            return tuple(sorted(entries, key=lambda entry: entry.label))

    def state_hash(self) -> int:
        """Return a value that changes whenever the attached keys change."""
        with self._lock:
            try:
                _, state = scan_devices()
            except Exception as error:
                raise DeviceError(DeviceError.SCAN_FAILED) from error
            return state

    def overview(self, device_id: DeviceId) -> TabData:
        """Describe the selected key and its enabled applications."""
        with self._lock:
            device, info = self._get_device_info(device_id)
            entry = self._create_entry(device_id, device, info)
            usb = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
            nfc = info.config.enabled_capabilities.get(TRANSPORT.NFC, CAPABILITY(0))
            rows = tuple(
                (
                    name,
                    "On" if capability & usb else "Off",
                    "On" if capability & nfc else "Off",
                )
                for capability, name in self.APPLICATIONS
            )
            return TabData(
                description="This YubiKey and the applications that are switched on. USB means a cable. NFC means wireless.",
                summary=(
                    ("Name", entry.name),
                    (
                        "Serial number",
                        str(entry.serial) if entry.serial is not None else "unknown",
                    ),
                    ("Firmware version", entry.firmware),
                    ("Shape", entry.form_factor),
                    ("Product ID", entry.product_id),
                    ("Connections", entry.transports),
                    ("Enabled applications", ", ".join(entry.enabled) or "none"),
                ),
                rows=rows,
                keys=tuple(name for _, name in self.APPLICATIONS),
            )

    def otp(self, device_id: DeviceId) -> TabData:
        """Report both one-time password slots and their settings."""
        with self._lock, self._open_otp(device_id) as connection:
            session = YubiOtpSession(connection)
            state = session.get_config_state()
            slots = (yubiotp.SLOT.ONE, yubiotp.SLOT.TWO)
            rows = tuple(
                (
                    str(slot.value),
                    "In use" if state.is_configured(slot) else "Empty",
                    "Yes" if state.is_touch_triggered(slot) else "No",
                )
                for slot in slots
            )
            return TabData(
                description="OTP means one-time password. A slot holds a password or code that the key types for you.",
                summary=(
                    ("Serial number", str(session.get_serial())),
                    ("OTP version", str(session.version)),
                ),
                rows=rows,
                keys=tuple(str(slot.value) for slot in slots),
            )

    def fido(self, device_id: DeviceId, pin: str | None = None) -> TabData:
        """Report passkey support, PIN state, and stored credentials."""
        with self._lock, self._open_fido(device_id, scan=pin is not None) as connection:
            ctap2 = Ctap2(connection)
            info = ctap2.info
            credential_management_supported = CredentialManagement.is_supported(info)
            pin_set = bool(info.options.get("clientPin"))
            blocked = False
            pin_status = "Not set"
            pin_tries_text = "N/A"
            if pin_set:
                try:
                    attempts_remaining, power_cycle = ClientPin(ctap2).get_pin_retries()
                except CtapError as error:
                    raise FidoError(error) from error
                blocked = attempts_remaining == 0
                pin_status = "Set" if attempts_remaining else "Blocked"
                pin_tries_text = (
                    str(attempts_remaining) if attempts_remaining else "Blocked"
                )
                if power_cycle:
                    pin_tries_text += " (replug the key first)"
            credentials = (
                self._list_credentials(ctap2, pin)
                if pin is not None and credential_management_supported
                else ()
            )
            if not credential_management_supported:
                status = "This YubiKey does not support passkeys."
            elif pin is None:
                if not pin_set:
                    status = "Set a FIDO2 PIN to list passkeys."
                elif blocked:
                    status = "FIDO2 PIN is blocked."
                else:
                    status = "Press p to enter the FIDO2 PIN."
            else:
                status = "No passkeys are stored."
            always_user_verification = info.options.get("alwaysUv")
            always_user_verification_text = (
                "Unknown"
                if always_user_verification is None
                else "Yes"
                if always_user_verification
                else "No"
            )
            credentials_remaining = (
                "Unknown"
                if info.remaining_disc_creds is None
                else str(info.remaining_disc_creds)
            )
            return TabData(
                description="FIDO2 is the passkey standard. A passkey is a password that a website stores on this key. The PIN check column shows when the key asks for the PIN or a fingerprint.",
                summary=(
                    (
                        "FIDO2 versions",
                        ", ".join(
                            self.FIDO_VERSION_LABELS[version]
                            for version in info.versions
                        ),
                    ),
                    ("Model ID", str(info.aaguid)),
                    ("FIDO2 PIN", pin_status),
                    ("PIN tries left", pin_tries_text),
                    (
                        "Shortest PIN",
                        f"{info.min_pin_length} characters",
                    ),
                    (
                        "Always ask for PIN or fingerprint",
                        always_user_verification_text,
                    ),
                    ("Passkey slots left", credentials_remaining),
                ),
                rows=tuple(
                    (
                        credential.rp_id,
                        credential.user,
                        credential.display_name,
                        credential.protection,
                        f"{credential.credential_id.hex()[:16]}…",
                    )
                    for credential in credentials
                ),
                keys=tuple(
                    credential.credential_id.hex() for credential in credentials
                ),
                status=status,
                requires_pin=(
                    pin is None
                    and credential_management_supported
                    and pin_set
                    and not blocked
                ),
            )

    @staticmethod
    def _certificate_name(certificate) -> str:
        attributes = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if attributes:
            return attributes[0].value
        return certificate.subject.rfc4514_string()

    @staticmethod
    def _describe_pin(metadata) -> str:
        """Report whether the value is the factory default and the tries left."""
        tries = f"{metadata.attempts_remaining} of {metadata.total_attempts} tries left"
        if metadata.attempts_remaining == 0:
            return f"block ({tries})"
        state = "factory default" if metadata.default_value else "set"
        return f"{state} ({tries})"

    @staticmethod
    def _is_retired_slot(slot: piv.SLOT) -> bool:
        """Say whether a PIV slot is one of the retired slots."""
        return slot.name.startswith("RETIRED")

    @staticmethod
    def _certificate_expiry(certificate) -> str:
        """Return the expiry date of a certificate, or N/A."""
        if certificate is None:
            return "N/A"
        return certificate.not_valid_after_utc.date().isoformat()

    def _piv_slot_rows(
        self, session: PivSession, cert_by_slot: dict
    ) -> Iterator[tuple[str, ...]]:
        """Yield one row per PIV slot, with a No key row for empty slots."""
        for slot in piv.SLOT:
            if slot is piv.SLOT.ATTESTATION:
                continue
            certificate = cert_by_slot.get(slot)
            name = self._certificate_name(certificate) if certificate else "N/A"
            expiry = self._certificate_expiry(certificate)
            try:
                metadata = session.get_slot_metadata(slot)
            except ApduError as error:
                if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
                    raise
                if self._is_retired_slot(slot) and certificate is None:
                    continue
                yield (
                    self.PIV_SLOT_LABELS[slot],
                    name,
                    "No key",
                    "N/A",
                    "N/A",
                    "N/A",
                    expiry,
                )
                continue
            yield (
                self.PIV_SLOT_LABELS[slot],
                name,
                self.PIV_KEY_TYPE_LABELS[metadata.key_type],
                self.PIV_PIN_POLICY_LABELS[metadata.pin_policy],
                self.PIV_TOUCH_POLICY_LABELS[metadata.touch_policy],
                SshKey.fingerprint(metadata.public_key) or "N/A",
                expiry,
            )

    def _piv_fallback_rows(self, cert_by_slot: dict) -> tuple[tuple[str, ...], ...]:
        """Build rows for firmware that cannot report slot metadata."""
        return tuple(
            (
                self.PIV_SLOT_LABELS[slot],
                self._certificate_name(cert_by_slot[slot])
                if slot in cert_by_slot
                else "N/A",
                "N/A",
                "N/A",
                "N/A",
                "N/A",
                self._certificate_expiry(cert_by_slot.get(slot)),
            )
            for slot in piv.SLOT
            if slot is not piv.SLOT.ATTESTATION
            and (not self._is_retired_slot(slot) or slot in cert_by_slot)
        )

    def piv(self, device_id: DeviceId) -> TabData:
        """Report key pairs, certificates, and their access policies."""
        with self._lock, self._open_smartcard(device_id, CAPABILITY.PIV) as connection:
            session = PivSession(connection)
            cert_by_slot = {
                slot: certificate
                for slot, certificate in list_certificates(session).items()
                if certificate is not None
            }
            try:
                rows = tuple(self._piv_slot_rows(session, cert_by_slot))
            except NotSupportedError:
                rows = self._piv_fallback_rows(cert_by_slot)
            return TabData(
                description="PIV is a smart card standard. It holds key pairs and certificates. The PIN check and touch check columns show when the key asks for the PIN or a touch. A slot without a key shows No key. Retired slots are hidden until they hold a key or certificate.",
                summary=(
                    ("PIV version", str(session.version)),
                    ("PIV PIN", self._describe_pin(session.get_pin_metadata())),
                    (
                        "PIV PUK (unlock code)",
                        self._describe_pin(session.get_puk_metadata()),
                    ),
                    ("Settings key", self._describe_management_key(session)),
                    ("Fingerprint login", self._describe_biometrics(session)),
                ),
                rows=rows,
                keys=tuple(row[0] for row in rows),
            )

    def piv_public_key(self, device_id: DeviceId, purpose: str) -> str:
        """Return the public key of one PIV slot in PEM form."""
        slot = next(
            slot for slot, label in self.PIV_SLOT_LABELS.items() if label == purpose
        )
        with self._lock, self._open_smartcard(device_id, CAPABILITY.PIV) as connection:
            try:
                metadata = PivSession(connection).get_slot_metadata(slot)
            except ApduError as error:
                if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
                    raise
                raise DeviceError(DeviceError.NO_SLOT_KEY) from error
        return metadata.public_key.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()

    @staticmethod
    def _policy(labels, label: str):
        """Map a display label back to its enum value."""
        return next(value for value, text in labels.items() if text == label)

    def piv_generate_key(
        self,
        device_id: DeviceId,
        purpose: str,
        management_key: str,
        pin_policy: str,
        touch_policy: str,
    ) -> None:
        """Generate a P-384 key in one empty PIV slot."""
        slot = next(
            slot for slot, label in self.PIV_SLOT_LABELS.items() if label == purpose
        )
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.PIV, scan=True) as connection,
        ):
            session = PivSession(connection)
            try:
                session.get_slot_metadata(slot)
            except ApduError as error:
                if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
                    raise
            else:
                raise DeviceError(DeviceError.SLOT_TAKEN)
            try:
                session.get_certificate(slot)
            except ApduError:
                pass
            else:
                raise DeviceError(DeviceError.SLOT_TAKEN)
            session.authenticate(bytes.fromhex(management_key))
            session.generate_key(
                slot,
                piv.KEY_TYPE.ECCP384,
                self._policy(self.PIV_PIN_POLICY_LABELS, pin_policy),
                self._policy(self.PIV_TOUCH_POLICY_LABELS, touch_policy),
            )

    def piv_delete_key(
        self, device_id: DeviceId, purpose: str, management_key: str
    ) -> None:
        """Delete the key and certificate in one PIV slot."""
        slot = next(
            slot for slot, label in self.PIV_SLOT_LABELS.items() if label == purpose
        )
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.PIV, scan=True) as connection,
        ):
            session = PivSession(connection)
            try:
                session.get_slot_metadata(slot)
            except ApduError as error:
                if error.sw != SW.REFERENCE_DATA_NOT_FOUND:
                    raise
            session.authenticate(bytes.fromhex(management_key))
            try:
                session.delete_key(slot)
            except NotSupportedError as error:
                raise DeviceError(DeviceError.DELETE_UNSUPPORTED) from error
            with suppress(ApduError):
                session.delete_certificate(slot)

    def piv_reset(self, device_id: DeviceId) -> None:
        """Reset the PIV application to the factory values."""
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.PIV, scan=True) as connection,
        ):
            PivSession(connection).reset()

    @staticmethod
    def _random_digits(count: int) -> str:
        """Return a random digit string of the given length."""
        return "".join(secrets.choice("0123456789") for _ in range(count))

    def piv_setup(self, device_id: DeviceId, pin: str) -> tuple[tuple[str, str], ...]:
        """Set new PIV secrets and return them for the user to store."""
        if not (pin.isdigit() and 6 <= len(pin) <= 8):
            raise DeviceError(DeviceError.PIV_PIN_FORMAT)
        puk = self._random_digits(8)
        management_key = secrets.token_hex(24)
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.PIV, scan=True) as connection,
        ):
            session = PivSession(connection)
            if not (
                session.get_pin_metadata().default_value
                and session.get_puk_metadata().default_value
            ):
                raise DeviceError(DeviceError.NOT_FACTORY)
            session.change_pin("123456", pin)
            session.change_puk("12345678", puk)
            session.authenticate(piv.DEFAULT_MANAGEMENT_KEY)
            session.set_management_key(
                piv.MANAGEMENT_KEY_TYPE.TDES, bytes.fromhex(management_key)
            )
        return (("PIV PUK", puk), ("Management key", management_key))

    def oath(self, device_id: DeviceId, oath_key: bytes | None = None) -> TabData:
        """Report stored two-step login accounts and their codes."""
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OATH, scan=oath_key is not None
            ) as connection,
        ):
            session = OathSession(connection)
            if session.locked and oath_key is not None:
                try:
                    session.validate(oath_key)
                except BadResponseError as error:
                    raise DeviceError(DeviceError.OATH_REJECTED) from error
            if session.locked:
                return TabData(
                    description="OATH creates one-time codes for two-step login. TOTP codes change every 30 s. HOTP codes change after each use.",
                    summary=(
                        ("OATH version", str(session.version)),
                        ("OATH password", "Set"),
                        ("OATH accounts", "Locked. Press p to unlock."),
                    ),
                    locked=True,
                    status="Press p to unlock OATH.",
                )
            entries = sorted(
                session.calculate_all().items(), key=lambda entry: entry[0]
            )
            now_ts = int(time.time())
            return TabData(
                description="OATH creates one-time codes for two-step login. TOTP codes change every 30 s. HOTP codes change after each use.",
                summary=(
                    ("OATH version", str(session.version)),
                    ("OATH password", "Set" if session.has_key else "None"),
                    ("OATH accounts", str(len(entries))),
                ),
                rows=tuple(
                    (
                        credential.issuer or "",
                        credential.name,
                        self.OATH_TYPE_LABELS[credential.oath_type],
                        "Yes" if credential.touch_required else "No",
                        code.value if code is not None else "Press c to show",
                        str(max(0, code.valid_to - now_ts)) if code is not None else "",
                    )
                    for credential, code in entries
                ),
                keys=tuple(credential.id.hex() for credential, _ in entries),
                status="No OATH accounts are stored." if not entries else "",
            )

    def openpgp(self, device_id: DeviceId) -> TabData:
        """Report encryption keys and their access policies."""
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.OPENPGP) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            data = get_openpgp_info(session)
            attestation = self._describe_attestation(session)
        summary = tuple(
            (self.OPENPGP_LABELS[name], self.format_value(value))
            for name, value in data.items()
            if not isinstance(value, dict) and name != "Require PIN for signature"
        )
        summary += (("Attestation", attestation),)
        return TabData(
            description="OpenPGP is a standard for email encryption and signing. KDF means key derivation function. It makes the PIN check stronger. PIN check and touch check show when the key asks for the PIN or a touch. A slot without a key shows No key.",
            summary=summary,
            rows=self._openpgp_rows(data),
            keys=tuple(self.OPENPGP_PURPOSE_LABELS.values()),
        )

    @staticmethod
    def _describe_attestation(session: openpgp.OpenPgpSession) -> str:
        """Report the Yubico certificate that proves the card is genuine."""
        try:
            session.get_certificate(openpgp.KEY_REF.ATT)
        except ApduError, NotSupportedError, ValueError:
            return "Not available"
        return "Yubico certificate"

    def _openpgp_rows(self, data: dict) -> tuple[tuple[str, ...], ...]:
        """Build one row per key slot, with a No key row for empty slots."""
        keys_data = {
            name: values for name, values in data.items() if isinstance(values, dict)
        }
        signature_pin_policy = self.OPENPGP_PIN_POLICY_LABELS[
            data["Require PIN for signature"]
        ]
        rows = []
        for ref, purpose in self.OPENPGP_PURPOSE_LABELS.items():
            values = keys_data.get(self.OPENPGP_KEY_LABELS[ref])
            if values is None:
                rows.append((purpose, "No key", "N/A", "N/A", "N/A"))
                continue
            fingerprint = str(values["Fingerprint"])
            digits = fingerprint.replace(" ", "")
            known = set(digits) != {"0"}
            rows.append(
                (
                    purpose,
                    fingerprint if known else "Not set",
                    digits[-16:] if known else "Not set",
                    signature_pin_policy if ref is openpgp.KEY_REF.SIG else "N/A",
                    self.OPENPGP_TOUCH_POLICY_LABELS[values["Touch policy"]],
                )
            )
        return tuple(rows)

    def openpgp_public_key(self, device_id: DeviceId, purpose: str) -> str:
        """Return the public key of one OpenPGP slot in PEM form."""
        ref = next(
            ref
            for ref, label in self.OPENPGP_PURPOSE_LABELS.items()
            if label == purpose
        )
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.OPENPGP) as connection,
        ):
            try:
                public_key = openpgp.OpenPgpSession(connection).get_public_key(ref)
            except ApduError as error:
                raise DeviceError(DeviceError.NO_SLOT_KEY) from error
        return public_key.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()

    def openpgp_delete_key(
        self, device_id: DeviceId, purpose: str, admin_pin: str
    ) -> None:
        """Delete the key in one OpenPGP slot."""
        ref = next(
            ref
            for ref, label in self.OPENPGP_PURPOSE_LABELS.items()
            if label == purpose
        )
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            if self.OPENPGP_KEY_LABELS[ref] not in get_openpgp_info(session):
                raise DeviceError(DeviceError.NO_SLOT_KEY)
            session.verify_admin(admin_pin)
            session.delete_key(ref)
            with suppress(ApduError):
                session.delete_certificate(ref)

    def openpgp_reset(self, device_id: DeviceId) -> None:
        """Reset the OpenPGP application to the factory values."""
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            safe_reset(connection)

    def openpgp_prepare(
        self, device_id: DeviceId, user_pin: str, admin_pin: str
    ) -> None:
        """Point all three key slots at NIST P-384 before generation."""
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            session.verify_pin(user_pin)
            session.verify_admin(admin_pin)
            # GnuPG asks the user PIN first when this policy is ONCE.
            session.set_signature_pin_policy(openpgp.PIN_POLICY.ONCE)
            for ref in (
                openpgp.KEY_REF.SIG,
                openpgp.KEY_REF.DEC,
                openpgp.KEY_REF.AUT,
            ):
                session.set_algorithm_attributes(
                    ref, openpgp.EcAttributes.create(ref, openpgp.OID.SECP384R1)
                )

    def openpgp_apply_policies(
        self,
        device_id: DeviceId,
        admin_pin: str,
        pin_policy: str,
        touch_policies: Mapping[str, str],
    ) -> None:
        """Set the signature PIN policy and the touch policy of each slot."""
        refs = {
            "sign": openpgp.KEY_REF.SIG,
            "encr": openpgp.KEY_REF.DEC,
            "auth": openpgp.KEY_REF.AUT,
        }
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            session.verify_admin(admin_pin)
            session.set_signature_pin_policy(
                self._policy(self.OPENPGP_PIN_POLICY_LABELS, pin_policy)
            )
            for slot, touch_policy in touch_policies.items():
                session.set_uif(
                    refs[slot],
                    self._policy(self.OPENPGP_TOUCH_POLICY_LABELS, touch_policy),
                )

    def openpgp_update_policy(
        self,
        device_id: DeviceId,
        purpose: str,
        admin_pin: str,
        pin_policy: str | None = None,
        touch_policy: str | None = None,
    ) -> None:
        """Update the PIN and touch policy of one existing OpenPGP key."""
        ref = next(
            ref
            for ref, label in self.OPENPGP_PURPOSE_LABELS.items()
            if label == purpose
        )
        if pin_policy is not None and ref is not openpgp.KEY_REF.SIG:
            raise DeviceError(DeviceError.OPENPGP_PIN_POLICY_SIGNATURE_ONLY)
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            if self.OPENPGP_KEY_LABELS[ref] not in get_openpgp_info(session):
                raise DeviceError(DeviceError.NO_SLOT_KEY)
            session.verify_admin(admin_pin)
            if pin_policy is not None:
                session.set_signature_pin_policy(
                    self._policy(self.OPENPGP_PIN_POLICY_LABELS, pin_policy)
                )
            if touch_policy is not None:
                session.set_uif(
                    ref,
                    self._policy(self.OPENPGP_TOUCH_POLICY_LABELS, touch_policy),
                )

    def openpgp_setup(
        self, device_id: DeviceId, pin: str
    ) -> tuple[tuple[str, str], ...]:
        """Set new OpenPGP PINs and return them for the user to store."""
        if len(pin) < 6:
            raise DeviceError(DeviceError.OPENPGP_PIN_FORMAT)
        admin_pin = self._random_digits(8)
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OPENPGP, scan=True
            ) as connection,
        ):
            session = openpgp.OpenPgpSession(connection)
            session.change_pin("123456", pin)
            session.change_admin("12345678", admin_pin)
        return (("Admin PIN", admin_pin),)

    def oath_unlock(self, device_id: DeviceId, password: str) -> bytes:
        """Verify the password guarding stored accounts and return its key."""
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.OATH, scan=True) as connection,
        ):
            session = OathSession(connection)
            if not session.has_key:
                raise DeviceError(DeviceError.OATH_UNPROTECTED)
            derived = session.derive_key(password)
            try:
                session.validate(derived)
            except BadResponseError as error:
                raise DeviceError(DeviceError.OATH_REJECTED) from error
            return derived

    def oath_add(
        self, device_id: DeviceId, data: CredentialData, oath_key: bytes | None = None
    ) -> None:
        """Store a new two-step login account."""
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.OATH, scan=True) as connection,
        ):
            session = OathSession(connection)
            self._unlock_oath(session, oath_key)
            session.put_credential(data)

    def oath_delete(
        self, device_id: DeviceId, credential_id: str, oath_key: bytes | None = None
    ) -> None:
        """Remove a stored two-step login account."""
        with (
            self._lock,
            self._open_smartcard(device_id, CAPABILITY.OATH, scan=True) as connection,
        ):
            session = OathSession(connection)
            self._unlock_oath(session, oath_key)
            session.delete_credential(bytes.fromhex(credential_id))

    def oath_code(
        self, device_id: DeviceId, credential_id: str, oath_key: bytes | None = None
    ) -> tuple[str, int]:
        """Calculate the current code and its remaining lifetime."""
        with (
            self._lock,
            self._open_smartcard(
                device_id, CAPABILITY.OATH, scan=oath_key is not None
            ) as connection,
        ):
            session = OathSession(connection)
            self._unlock_oath(session, oath_key)
            if (
                credential := next(
                    (
                        listed
                        for listed in session.list_credentials()
                        if listed.id.hex() == credential_id
                    ),
                    None,
                )
            ) is None:
                raise DeviceError(DeviceError.OATH_ACCOUNT_MISSING)
            try:
                code = session.calculate_code(credential)
            except ApduError as error:
                if error.sw == SW.SECURITY_CONDITION_NOT_SATISFIED:
                    raise DeviceError(DeviceError.OATH_TOUCH_MISSING) from error
                raise
            return code.value, max(0, code.valid_to - int(time.time()))

    def otp_swap(self, device_id: DeviceId) -> None:
        """Exchange the two one-time password slots."""
        with self._lock, self._open_otp(device_id, scan=True) as connection:
            YubiOtpSession(connection).swap_slots()

    def otp_delete(self, device_id: DeviceId, slot: int) -> None:
        """Clear one one-time password slot."""
        with self._lock, self._open_otp(device_id, scan=True) as connection:
            YubiOtpSession(connection).delete_slot(yubiotp.SLOT(slot))

    def fido_delete(self, device_id: DeviceId, pin: str, credential_id: str) -> None:
        """Remove a stored passkey."""
        with self._lock, self._open_fido(device_id, scan=True) as connection:
            ctap2 = Ctap2(connection)
            if not CredentialManagement.is_supported(ctap2.info):
                raise DeviceError(DeviceError.PASSKEYS_UNSUPPORTED)
            client_pin = ClientPin(ctap2)
            try:
                token = client_pin.get_pin_token(
                    pin, ClientPin.PERMISSION.CREDENTIAL_MGMT
                )
                CredentialManagement(ctap2, client_pin.protocol, token).delete_cred(
                    PublicKeyCredentialDescriptor(
                        type="public-key", id=bytes.fromhex(credential_id)
                    )
                )
            except CtapError as error:
                raise FidoError(error) from error

    def _create_entry(
        self, device_id: DeviceId, device: YkmanDevice, info: DeviceInfo
    ) -> DeviceEntry:
        enabled = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
        return DeviceEntry(
            device_id=device_id,
            name=get_name(info, None),
            serial=info.serial,
            firmware=str(info.version),
            form_factor=str(info.form_factor),
            product_id=(f"0x{device.pid:04x}" if device.pid is not None else "unknown"),
            transports=", ".join(
                self.TRANSPORT_LABELS[transport]
                for transport in info.supported_capabilities
            ),
            enabled=tuple(
                name for capability, name in self.APPLICATIONS if capability & enabled
            ),
        )

    @staticmethod
    def _identify(device: YkmanDevice, info: DeviceInfo) -> DeviceId:
        if info.serial is not None:
            return info.serial
        return str(device.fingerprint)

    def _get_device_info(self, device_id: DeviceId) -> tuple[YkmanDevice, DeviceInfo]:
        try:
            return self._devices[device_id]
        except KeyError:
            raise DeviceError(DeviceError.DISCONNECTED) from None

    def _get_device(self, device_id: DeviceId) -> YkmanDevice:
        return self._get_device_info(device_id)[0]

    def _require(self, device_id: DeviceId, capability: CAPABILITY) -> None:
        _, info = self._get_device_info(device_id)
        enabled = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
        if capability not in enabled:
            name = dict(self.APPLICATIONS)[capability]
            raise DeviceError(DeviceError.NOT_ENABLED.format(name=name))

    def _open[T](self, device_id: DeviceId, connection_type: type[T]) -> T:
        device = self._get_device(device_id)
        error: Exception | None = None
        for attempt in range(3):
            if attempt:
                time.sleep(0.2 * attempt)
            try:
                return device.open_connection(connection_type)
            except self.OPEN_ERRORS as caught:
                error = caught
        raise DeviceError(DeviceError.OPEN_FAILED) from error

    @contextmanager
    def _open_smartcard(
        self, device_id: DeviceId, capability: CAPABILITY, scan: bool = False
    ) -> Iterator[SmartCardConnection]:
        if scan:
            self._scan_locked()
        self._require(device_id, capability)
        with self._open(device_id, SmartCardConnection) as connection:
            yield connection

    @contextmanager
    def _open_otp(
        self, device_id: DeviceId, scan: bool = False
    ) -> Iterator[OtpConnection | SmartCardConnection]:
        if scan:
            self._scan_locked()
        self._require(device_id, CAPABILITY.OTP)
        try:
            connection = self._open(device_id, OtpConnection)
        except DeviceError:
            device = self._get_device(device_id)
            if not device.supports_connection(SmartCardConnection):
                raise
            connection = self._open(device_id, SmartCardConnection)
        with connection as connection:
            yield connection

    def _open_fido(self, device_id: DeviceId, scan: bool = False) -> CtapDevice:
        if scan:
            self._scan_locked()
        self._require(device_id, CAPABILITY.FIDO2)
        device = self._get_device(device_id)
        connection_type = (
            FidoConnection
            if device.supports_connection(FidoConnection)
            else SmartCardCtapDevice
        )
        return self._open(device_id, connection_type)

    def _list_credentials(self, ctap2: Ctap2, pin: str) -> tuple[FidoCredential, ...]:
        client_pin = ClientPin(ctap2)
        try:
            token = client_pin.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
            credential_management = CredentialManagement(
                ctap2, client_pin.protocol, token
            )
            credentials = []
            for rp in credential_management.enumerate_rps():
                rp_id = rp[CredentialManagement.RESULT.RP]["id"]
                for credential in credential_management.enumerate_creds(
                    rp[CredentialManagement.RESULT.RP_ID_HASH]
                ):
                    user = credential[CredentialManagement.RESULT.USER]
                    credentials.append(
                        FidoCredential(
                            rp_id=rp_id,
                            user=user.get("name")
                            or FidoCredential.decode_user_id(user["id"]),
                            display_name=user.get("displayName", ""),
                            protection=FidoCredential.format_protection(
                                credential.get(CredentialManagement.RESULT.CRED_PROTECT)
                            ),
                            credential_id=credential[
                                CredentialManagement.RESULT.CREDENTIAL_ID
                            ]["id"],
                        )
                    )
        except CtapError as error:
            raise FidoError(error) from error
        return tuple(sorted(credentials, key=lambda item: (item.rp_id, item.user)))

    def _unlock_oath(self, session: OathSession, oath_key: bytes | None) -> None:
        if not session.locked:
            return
        if oath_key is None:
            raise DeviceError(DeviceError.OATH_LOCKED)
        try:
            session.validate(oath_key)
        except BadResponseError as error:
            raise DeviceError(DeviceError.OATH_REJECTED) from error

    def _describe_management_key(self, session: PivSession) -> str:
        try:
            metadata = session.get_management_key_metadata()
        except NotSupportedError:
            return self.MANAGEMENT_KEY_LABELS[session.management_key_type]
        state = "factory default" if metadata.default_value else "set"
        key_type = self.MANAGEMENT_KEY_LABELS[metadata.key_type]
        return f"{key_type}, {state}"

    def _describe_biometrics(self, session: PivSession) -> str:
        try:
            metadata = session.get_bio_metadata()
        except NotSupportedError:
            return "Not supported"
        if not metadata.configured:
            return "No fingerprints enrolled"
        attempts = metadata.attempts_remaining
        return (
            f"Fingerprints enrolled, {attempts} "
            f"{'try' if attempts == 1 else 'tries'} left"
        )
