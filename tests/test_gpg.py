"""Drive the GnuPG card edit dialogue against a fake GnuPG."""

import sys
from pathlib import Path

import pytest

from ykman_tui.gpg import Gpg, GpgError

FAKE = """#!{python}
import sys
from pathlib import Path

log = Path(__file__).with_name("answers.log")
if "--card-status" in sys.argv:
    print("Signature key ....: AAAA")
    print("Encryption key....: CCCC")
    print("Authentication key: EEEE")
    raise SystemExit(0)

for keyword in {prompts!r}:
    kind = "GET_HIDDEN" if keyword == "passphrase.enter" else "GET_LINE"
    print(f"[GNUPG:] {{kind}} {{keyword}}", flush=True)
    answer = sys.stdin.readline().rstrip("\\n")
    with log.open("a", encoding="utf-8") as handle:
        handle.write(f"{{keyword}}={{answer}}\\n")
raise SystemExit(0)
"""

DIALOGUE = [
    "cardedit.prompt",
    "cardedit.prompt",
    "cardedit.genkeys.backup_enc",
    "passphrase.enter",
    "passphrase.enter",
    "keygen.valid",
    "keygen.name",
    "keygen.email",
    "keygen.comment",
    "keygen.userid.cmd",
    "cardedit.prompt",
]


def _install_fake(monkeypatch, tmp_path: Path, prompts: list[str]) -> Path:
    binary = tmp_path / "gpg"
    binary.write_text(
        FAKE.format(python=sys.executable, prompts=prompts), encoding="utf-8"
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path))
    return tmp_path / "answers.log"


def _answers(log: Path) -> list[tuple[str, str]]:
    return [
        tuple(line.split("=", 1))
        for line in log.read_text(encoding="utf-8").splitlines()
    ]


def test_create_answers_each_pin_prompt(monkeypatch, tmp_path):
    """Each PIN prompt takes the next PIN. A static PIN makes the second one fail."""
    log = _install_fake(monkeypatch, tmp_path, DIALOGUE)

    Gpg().create("Jane Doe", "jane@example.com", "365", "111111", "22222222")

    answers = _answers(log)
    assert [value for key, value in answers if key == "passphrase.enter"] == [
        "111111",
        "22222222",
    ]
    assert [value for key, value in answers if key == "cardedit.prompt"] == [
        "admin",
        "generate",
        "quit",
    ]
    assert ("keygen.valid", "365") in answers
    assert ("keygen.name", "Jane Doe") in answers
    assert ("keygen.email", "jane@example.com") in answers


def test_create_stops_on_unknown_prompt(monkeypatch, tmp_path):
    """An unknown question stops the run before any PIN reaches the card."""
    log = _install_fake(
        monkeypatch,
        tmp_path,
        ["cardedit.prompt", "keygen.surprise"],
    )

    with pytest.raises(GpgError, match="does not know: keygen.surprise"):
        Gpg().create("Jane Doe", "jane@example.com", "365", "111111", "22222222")

    assert [value for key, value in _answers(log) if key == "passphrase.enter"] == []
