import shutil
import subprocess
import sys


def _commands() -> list[list[str]]:
    """List the clipboard tools to try, in order, for this platform."""
    match sys.platform:
        case "darwin":
            return [["pbcopy"]]
        case _:
            return [
                ["wl-copy"],
                ["xclip", "-selection", "clipboard"],
                ["xsel", "--clipboard", "--input"],
            ]


def copy_text(text: str) -> bool:
    """Copy text with a system clipboard tool. Return False when none works."""
    for command in _commands():
        if shutil.which(command[0]) is None:
            continue
        try:
            result = subprocess.run(  # noqa: S603
                command, input=text, text=True, check=False
            )
        except OSError:
            continue
        if result.returncode == 0:
            return True
    return False
