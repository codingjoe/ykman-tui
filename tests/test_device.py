"""Check the OpenPGP table and the attestation line."""

from yubikit import openpgp

from ykman_tui.device import DeviceService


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
    assert (
        DeviceService._describe_attestation(FakeSession()) == "Yubico certificate"
    )


def test_attestation_missing_is_reported():
    assert (
        DeviceService._describe_attestation(FakeSession(ValueError("none")))
        == "Not available"
    )
