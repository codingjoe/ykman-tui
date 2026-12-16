"""Check the OpenPGP table and the attestation line."""

from contextlib import contextmanager

import pytest
from yubikit import openpgp

from ykman_tui import device as device_module
from ykman_tui.device import DeviceError, DeviceService


def _info(keys: dict) -> dict:
    return {"Require PIN for signature": openpgp.PIN_POLICY.ONCE, **keys}


def test_openpgp_rows_cover_only_key_slots():
    """Attestation holds a certificate, so the table has three key rows."""
    rows = DeviceService()._openpgp_rows(
        _info(
            {
                "Signature key": {
                    "Fingerprint": "AAAA BBBB",
                    "Touch policy": openpgp.UIF.ON,
                }
            }
        )
    )

    assert [row[0] for row in rows] == ["Signature", "Decryption", "Authentication"]
    assert rows[0][1] == "AAAA BBBB"


def test_openpgp_rows_mark_empty_slots():
    rows = DeviceService()._openpgp_rows(_info({}))

    assert [row[1] for row in rows] == ["No key", "No key", "No key"]


class FakeSession:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error

    def get_certificate(self, ref):
        if self.error is not None:
            raise self.error
        return object()


def test_attestation_is_reported():
    assert DeviceService._describe_attestation(FakeSession()) == "Yubico certificate"


def test_attestation_missing_is_reported():
    assert (
        DeviceService._describe_attestation(FakeSession(ValueError("none")))
        == "Not available"
    )


class FakeOpenPgpSession:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def verify_admin(self, admin_pin: str) -> None:
        self.calls.append(("verify_admin", admin_pin))

    def set_signature_pin_policy(self, policy) -> None:
        self.calls.append(("set_signature_pin_policy", policy))

    def set_uif(self, ref, uif) -> None:
        self.calls.append(("set_uif", ref, uif))


def _create_service_with_openpgp(monkeypatch, session, data):
    service = DeviceService()

    @contextmanager
    def open_smartcard(*args, **kwargs):
        yield object()

    monkeypatch.setattr(service, "_open_smartcard", open_smartcard)
    monkeypatch.setattr(
        device_module.openpgp, "OpenPgpSession", lambda connection: session
    )
    monkeypatch.setattr(device_module, "get_openpgp_info", lambda _session: data)
    return service


def test_openpgp_update_policy__signature_key(monkeypatch):
    """Verify the admin PIN and apply both policies to the signature key."""
    session = FakeOpenPgpSession()
    service = _create_service_with_openpgp(monkeypatch, session, {"Signature key": {}})

    service.openpgp_update_policy(
        1, "Signature", "22222222", "Every use", "Cached (15 s)"
    )

    assert session.calls == [
        ("verify_admin", "22222222"),
        ("set_signature_pin_policy", openpgp.PIN_POLICY.ALWAYS),
        ("set_uif", openpgp.KEY_REF.SIG, openpgp.UIF.CACHED),
    ]


def test_openpgp_update_policy__touch_only(monkeypatch):
    """Apply only the touch policy."""
    session = FakeOpenPgpSession()
    service = _create_service_with_openpgp(monkeypatch, session, {"Decryption key": {}})

    service.openpgp_update_policy(1, "Decryption", "22222222", touch_policy="On")

    assert session.calls == [
        ("verify_admin", "22222222"),
        ("set_uif", openpgp.KEY_REF.DEC, openpgp.UIF.ON),
    ]


def test_openpgp_update_policy__requires_key(monkeypatch):
    """Raise DeviceError when the slot holds no key."""
    session = FakeOpenPgpSession()
    service = _create_service_with_openpgp(monkeypatch, session, {})

    with pytest.raises(DeviceError):
        service.openpgp_update_policy(
            1, "Authentication", "22222222", touch_policy="Off"
        )

    assert session.calls == []
