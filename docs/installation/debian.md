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
- `/usr/lib/sysusers.d/sftcrd.conf` — creates the unprivileged `sftcrd` system user and group
- `/usr/lib/udev/rules.d/60-sftcrd.rules` — grants group `sftcrd` access to `/dev/uhid` and `uaccess` for virtual `hidraw` devices
- `/usr/lib/systemd/system/sftcrd.socket` & `sftcrd.service` — socket-activated systemd units running as `sftcrd:sftcrd` (disabled by default)
- `/usr/lib/systemd/system/pcscd.service.d/sftcrd.conf` — orders `pcscd.service` after `sftcrd.socket` and grants access to `/run/sftcrd`
- `/etc/reader.conf.d/sftcrd.conf` — registers the `sftcrd` reader at `/run/sftcrd/sftcrd.sock`
- `/etc/default/sftcrd` — optional `SFTCRD_ARGS` and `RUST_LOG` environment settings

## Configure and Start `sftcrd`

To customize initial card state or enable Linux UHID (`--uhid`), place a TOML configuration at `/etc/sftcrd/config.toml` (readable by group `sftcrd`) and set `SFTCRD_ARGS` in `/etc/default/sftcrd`:

```bash
sudo install -d -m 0750 -o root -g sftcrd /etc/sftcrd
sudo install -m 0640 -o root -g sftcrd ./card.toml /etc/sftcrd/config.toml
sudo tee /etc/default/sftcrd >/dev/null <<'EOF'
SFTCRD_ARGS="--config /etc/sftcrd/config.toml"
RUST_LOG="info"
EOF
```

Enable and start `sftcrd.socket` (or `sftcrd.service` as well if you passed `--uhid` so `/dev/hidraw*` is created immediately), then restart `pcscd`:

```bash
sudo systemctl enable --now sftcrd.socket
# If using --uhid, also start sftcrd.service directly:
# sudo systemctl enable --now sftcrd.service
sudo systemctl restart pcscd
```

Verify that `pcscd` sees the virtual card:

```bash
opensc-tool -l
```

> **Note:** On Debian/Ubuntu systems with `polkit`, headless or non-console sessions (such as CI runners or SSH) may need a polkit rule allowing `org.debian.pcsc-lite.access_pcsc` and `org.debian.pcsc-lite.access_card` for non-root users to query `pcscd`.
