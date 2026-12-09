# Security

swirlgate is a firewall: a flaw in it can expose a whole network. Please report vulnerabilities
privately, not in a public issue.

- **How:** GitHub's private vulnerability reporting — the repository's *Security* tab →
  *Report a vulnerability*. If that is not possible, e-mail **security@swirlgate.org**.
- **What helps:** the version (`swirlgate --version` or the console's footer), the config section
  involved, steps to reproduce, and what an attacker gains.
- **What to expect:** an acknowledgement within a few days; a fix is released as a new version on the
  usual update path, and the advisory is published with it.

Supported: the latest release only (the project is pre-1.0).

## The apt repository's signing key

Packages on `apt.swirlgate.org` are signed with one key, *Swirlgate archive signing key
<archive@swirlgate.org>*:

```
EF0F BDF7 392B 7850 12A0  8736 61FF EF38 2A0E E97D
```

Its signing subkey is `1F89 2C55 98A7 9207 16C6  E916 4520 E914 4B7F 3AD8`. The key file is `packaging/apt/swirlgate.gpg` in the repository and
`https://apt.swirlgate.org/swirlgate.gpg` on the host; `gpg --show-keys <file>` must print the fingerprint above.
