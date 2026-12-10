"""Create OpenPGP keys on the card with GnuPG."""

import shutil
import subprocess


class GpgError(Exception):
    """Signal that GnuPG failed."""

    MISSING = "GnuPG is not installed."
    FAILED = "GnuPG failed."
    UNKNOWN_PROMPT = "GnuPG asked a question ykman-tui does not know: {keyword}"
    EMPTY_SLOT = "The {keys} slot is still empty. GnuPG said:\n{detail}"
    CARD_BUSY = (
        "GnuPG cannot reach the YubiKey. Unplug the key, plug it back in, "
        "and try again.\n\nGnuPG said:\n{detail}"
    )

    @classmethod
    def from_output(cls, stderr: str) -> GpgError:
        """Return an error that carries the last lines GnuPG printed."""
        lines = [line for line in stderr.strip().splitlines() if line.strip()]
        detail = "\n".join(lines[-6:]) or cls.FAILED
        if "selecting card failed" in stderr:
            return cls(cls.CARD_BUSY.format(detail=detail))
        return cls(detail)


class Gpg:
    """Create OpenPGP keys on the card, so the secrets never leave it."""

    SLOT_LABELS = {
        "sign": "Signature key",
        "encr": "Encryption key",
        "auth": "Authentication key",
    }
    # GnuPG checks the user PIN first, then writes each key with the admin
    # PIN. The spares cover card writes when the card drops its cache.
    PIN_ORDER = ("user", "admin", "admin", "admin")

    def __init__(self) -> None:
        self.path = shutil.which("gpg")

    def create(
        self,
        name: str,
        email: str,
        days: str,
        user_pin: str,
        admin_pin: str,
    ) -> None:
        """Generate the three keys inside the card and build the certificate."""
        if self.path is None:
            raise GpgError(GpgError.MISSING)
        stderr = self._card_edit(name, email, days, user_pin, admin_pin)
        for label in self.SLOT_LABELS.values():
            self._verify(label, stderr)

    def _card_edit(
        self, name: str, email: str, days: str, user_pin: str, admin_pin: str
    ) -> str:
        pins = {"user": user_pin, "admin": admin_pin}
        answers = {
            "passphrase.enter": [pins[kind] for kind in self.PIN_ORDER],
            "cardedit.prompt": ["admin", "generate", "quit"],
            "cardedit.genkeys.backup_enc": ["n"],
            "cardedit.genkeys.replace_keys": ["n"],
            "keygen.valid": [days],
            "keygen.name": [name],
            "keygen.email": [email],
            "keygen.comment": [""],
            "keygen.userid.cmd": ["O"],
        }
        process = subprocess.Popen(  # noqa: S603
            [
                self.path,
                "--no-tty",
                "--status-fd",
                "1",
                "--command-fd",
                "0",
                "--pinentry-mode",
                "loopback",
                "--card-edit",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        try:
            self._answer(process, answers)
            stderr = process.stderr.read()
        finally:
            process.kill()
            process.wait()
        if process.returncode != 0:
            raise GpgError.from_output(stderr)
        return stderr

    @staticmethod
    def _answer(process: subprocess.Popen, answers: dict[str, list[str]]) -> None:
        for line in process.stdout:
            if not line.startswith("[GNUPG:] "):
                continue
            parts = line.removeprefix("[GNUPG:] ").split()
            if not parts or parts[0] not in ("GET_LINE", "GET_BOOL", "GET_HIDDEN"):
                continue
            keyword = parts[1] if len(parts) > 1 else ""
            pending = answers.get(keyword)
            if not pending:
                raise GpgError(GpgError.UNKNOWN_PROMPT.format(keyword=keyword))
            process.stdin.write(f"{pending.pop(0)}\n")
            process.stdin.flush()

    def _verify(self, label: str, stderr: str) -> None:
        result = self._run(["--card-status"])
        lines = [line for line in result.stdout.splitlines() if line.startswith(label)]
        if lines and "[none]" not in lines[0]:
            return
        raise GpgError(
            GpgError.EMPTY_SLOT.format(keys=label, detail=self._tail(stderr))
        )

    @staticmethod
    def _tail(stderr: str) -> str:
        lines = [line for line in stderr.strip().splitlines() if line.strip()]
        return "\n".join(lines[-6:]) or "no output"

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        result = subprocess.run(  # noqa: S603
            [self.path, *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise GpgError.from_output(result.stderr)
        return result
