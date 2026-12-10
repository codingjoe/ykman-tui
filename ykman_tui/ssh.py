import base64
import hashlib
import struct

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class SshKey:
    """Identify a public key the way OpenSSH does."""

    CURVE_NAMES = {
        ec.SECP256R1: "nistp256",
        ec.SECP384R1: "nistp384",
        ec.SECP521R1: "nistp521",
    }

    @classmethod
    def fingerprint(cls, public_key: object) -> str | None:
        """Return the SHA256 fingerprint, or None when SSH has no such key type."""
        match public_key:
            case rsa.RSAPublicKey():
                numbers = public_key.public_numbers()
                blob = (
                    cls._string(b"ssh-rsa")
                    + cls._mpint(numbers.e)
                    + cls._mpint(numbers.n)
                )
            case ed25519.Ed25519PublicKey():
                blob = cls._string(b"ssh-ed25519") + cls._string(
                    public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
                )
            case ec.EllipticCurvePublicKey():
                name = cls.CURVE_NAMES[type(public_key.curve)]
                blob = (
                    cls._string(f"ecdsa-sha2-{name}".encode())
                    + cls._string(name.encode())
                    + cls._string(
                        public_key.public_bytes(
                            Encoding.X962, PublicFormat.UncompressedPoint
                        )
                    )
                )
            case _:
                return None
        digest = hashlib.sha256(blob).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

    @staticmethod
    def _string(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value

    @classmethod
    def _mpint(cls, value: int) -> bytes:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return cls._string(raw)
