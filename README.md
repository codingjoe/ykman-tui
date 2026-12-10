<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/codingjoe/ykman-tui/main/docs/images/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/codingjoe/ykman-tui/main/docs/images/logo-light.svg">
    <img alt="ykman-tui: Inspect and manage your YubiKey from the terminal." src="https://raw.githubusercontent.com/codingjoe/ykman-tui/main/docs/images/logo-light.svg">
  </picture>
</p>

[![PyPI Version](https://img.shields.io/pypi/v/ykman-tui.svg)](https://pypi.python.org/pypi/ykman-tui/)
[![Test Coverage](https://codecov.io/gh/codingjoe/ykman-tui/branch/main/graph/badge.svg)](https://codecov.io/gh/codingjoe/ykman-tui)
[![GitHub License](https://img.shields.io/github/license/codingjoe/ykman-tui)](https://raw.githubusercontent.com/codingjoe/ykman-tui/main/LICENSE)

# ykman-tui

Inspect and manage your YubiKey from the terminal.

![ykman-tui Device tab](https://raw.githubusercontent.com/codingjoe/ykman-tui/main/docs/images/screenshot.svg)

## Usage

```console
uvx ykman-tui
```

## Use the keys

Use OpenPGP with GnuPG for SSH and Git signing. Set it up one time.

**Install GnuPG.**

- macOS: `brew install gnupg pinentry-mac` with
  [Homebrew](https://formulae.brew.sh/formula/gnupg)
- Linux: `sudo apt install gnupg` from
  [GnuPG](https://gnupg.org/download/)
- Windows: install [Gpg4win](https://www.gpg4win.org/)

**Configure the PIN dialog.** The default PIN entry needs a terminal. The
dialog works from every application. On macOS, add this line to
`~/.gnupg/gpg-agent.conf`:

```text
pinentry-program /opt/homebrew/bin/pinentry-mac
```

Then restart the agent.

```console
gpgconf --kill gpg-agent
```

**Add the agent socket to your shell profile.**

```console
export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)
```

**Read the card.**

```console
gpg --card-status
```

**Create OpenPGP keys.** Press `n` on the OpenPGP tab.

**Sign your commits with the GPG key.** Use the key ID from the app. Keep
the OpenPGP format. The SSH format makes Git ignore this key.

```console
git config --global gpg.format openpgp
git config --global user.signingkey "<key id>"
git config --global commit.gpgsign true
```

**Add the GPG key to GitHub.** Export the public key block. Add it as a GPG
key.

```console
gpg --armor --export "<key id>"
```

**Add the SSH key to GitHub.** Export the same key in SSH format. Add it as
an SSH authentication key. The GPG key does not permit SSH access.

```console
gpg --export-ssh-key "<key id>"
```

**Copy the SSH key to your hosts.** Write the public key to a file. Then
install the file on the host.

```console
ssh-add -L > /tmp/yubikey-ssh.pub
ssh-copy-id -i /tmp/yubikey-ssh.pub user@host
```

Now `ssh user@host` uses the key. Enter the User PIN. Touch the key if the
touch policy asks for it.

GitHub marks a commit as verified only if the email in the key is a verified
email on your account.

The app shows the key ID and the SSH fingerprint. Both match GitHub.
