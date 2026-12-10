# Debian / Ubuntu

Pre-built `.deb` packages for `amd64` (`x86_64`) and `arm64` (`aarch64`) are published on [GitHub Releases](https://github.com/plaflamme/sftcrd/releases/latest).

## Install the `.deb` Package

Download the package for your architecture (`amd64` or `arm64`) and install it with `apt`:

```bash
VERSION=0.2.0
ARCH=$(dpkg --print-architecture)
curl -fsSLO "https://github.com/plaflamme/sftcrd/releases/download/v${VERSION}/sftcrd_${VERSION}_${ARCH}.deb"
sudo apt-get update
sudo apt-get install -y "./sftcrd_${VERSION}_${ARCH}.deb"
```

The package depends on `pcscd` and installs:

- `/usr/bin/sftcrd` — statically linked `sftcrd` daemon
- `/usr/lib/pcsc/drivers/libsftcrd_ifd.so` — PC/SC-Lite IFD handler
- `/etc/reader.conf.d/sftcrd.conf` — registers the `sftcrd` reader at `/run/sftcrd/sftcrd.sock`
- `/usr/lib/systemd/system/pcscd.service.d/sftcrd.conf` — grants `pcscd.service` access to `/run/sftcrd`

## Start `sftcrd` and `pcscd`

Create `/run/sftcrd`, start `sftcrd pcscd` on `/run/sftcrd/sftcrd.sock`, and restart `pcscd` so it loads the reader configuration:

```bash
sudo mkdir -p /run/sftcrd
sudo chmod 0755 /run/sftcrd
sudo sftcrd pcscd --socket /run/sftcrd/sftcrd.sock --config ./card.toml &
sudo systemctl restart pcscd
```

Verify that `pcscd` sees the virtual card:

```bash
opensc-tool -l
```

> **Note:** On Debian/Ubuntu systems with `polkit`, headless or non-console sessions (such as CI runners or SSH) may need a polkit rule allowing `org.debian.pcsc-lite.access_pcsc` and `org.debian.pcsc-lite.access_card` for non-root users to query `pcscd`.
