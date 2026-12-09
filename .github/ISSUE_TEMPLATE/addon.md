---
name: Add-on proposal
about: Propose an add-on before writing it (read dev/ADDONS.md first)
labels: addon
---

An add-on is added by pull request, after a go on this issue. [`dev/ADDONS.md`](https://github.com/swirlgate/swirlgate/blob/main/dev/ADDONS.md) says what is accepted.

**What it is, and who needs it**

**Packages and where they come from**

Debian, or the vendor's own repository (give the address, the suite and the key fingerprint, and say why Debian's package is not enough).

**What it adds to `swirlgate.toml`**

The table, its keys and their defaults.

**What the console shows and lets a person do**

**What it costs**

Memory and CPU at rest and under load, and the hardware you measured on.

**How it is removed**

What stops, what the packages leave behind, and what the config does afterwards.

**Licence**

Of the software, and of what it pulls in.

**Who maintains it, and how upstream releases**

**Would you write it?** yes / no / with help
