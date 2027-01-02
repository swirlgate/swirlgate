# packaging/apt

- `52swirlgate-unattended-upgrades` — the firewall's nightly run (Debian's origins only; the `swirlgate`
  package installs it).
- `53swirlgate-addon-services` — around every dpkg run: the add-on services that still run a replaced program are
  restarted after it, and a link in Zeek's spool is replaced before it.
- `swirlgate.gpg` — the public key of the project's apt repository (apt.swirlgate.org), binary form
  (`gpg --export <fingerprint>`, no `--armor`), exactly one key: `EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D`
  (signing subkey `1F89 2C55 98A7 9207 16C6  E916 4520 E914 4B7F 3AD8`). `tools/apt-repo.sh` signs and uploads only against this file, and the installer
  ISO writes the swirlgate apt source only when it is here.
- `index.html` — the page at the root of apt.swirlgate.org; `tools/apt-repo.sh` fills in the key's fingerprint
  (`@FINGERPRINT@`) and uploads it with the repository (`dev/APT-REPOSITORY.md`, "The landing page").
