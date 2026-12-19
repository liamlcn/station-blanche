# Station Blanche — USB Malware Scanning Kiosk (Debian 13)

A turnkey installer that converts a fresh Debian 13 (Trixie) machine into a
**"clean station"** kiosk: an air-gappable workstation whose only job is to
**scan USB drives for malware before they are allowed onto the production
network**.

When the operator plugs a USB stick in, the device is mounted strictly
read-only, scanned with ClamAV and YARA, and the verdict (clean, infected,
incomplete, error) is displayed full-screen. The kiosk never executes anything from the stick
and never copies its contents anywhere.

---

## Features

- **Hands-free kiosk UI** — boots straight into a full-screen scanning
  interface (Openbox + LightDM auto-login + yad).
- **Custom branding** — background colour, organisation logo,
  hostname + IP shown on the idle screen, all configurable in an
  optional `install.conf`.
- **Automatic detection** — udev triggers a templated systemd unit on USB
  insertion; no operator action required. Works for USB flash drives
  and USB hard disks (including UAS USB-SATA bridges).
- **Wide filesystem support** — FAT/exFAT, NTFS, ext2/3/4 mounted read-only.
- **Strict read-only mount** — `ro,noexec,nosuid,nodev`. Contents of the
  stick cannot run, cannot mark files setuid, cannot present device nodes.
- **Two engines** — ClamAV (hourly signature updates via `freshclam`) and
  YARA (local rules + Florian Roth's `signature-base`, compiled once and
  refreshed weekly by a systemd timer).
- **Honest verdicts** — a scan that could not inspect everything
  (encrypted archives, files over the ClamAV limits, unreadable files,
  YARA unavailable) is reported as **incomplete** (orange), never as clean.
- **Whole-disk scan** — every partition of a stick is scanned and the
  operator gets a single verdict (the worst one) per device.
- **AppArmor confinement** — Debian's AppArmor profile on `/usr/sbin/clamd`
  is kept active and extended with a local override allowing access to
  `/mnt/station-blanche/**`. Limits clamd's filesystem reach if it ever
  gets exploited.
- **Auto-patched OS** — `unattended-upgrades` for Debian security +
  stable-updates, with automatic 04:00 reboot if required.
- **Local firewall** — `nftables` with default-DROP policy, SSH inbound
  only (rate-limited), outbound limited to DNS / NTP / HTTP(S).
- **Network hardening** — IPv6 disabled, IP forwarding off, reverse-path
  filtering, ICMP redirects ignored.
- **BadUSB-as-NIC mitigation** — kernel modules that let a USB device
  pose as an Ethernet adapter (CDC-Ethernet, RNDIS, NCM, EEM, etc.) are
  blacklisted, defeating attacks like PoisonTap.
- **Scan logs** persisted under `/var/log/station-blanche/`.

---

## Requirements

- **Hardware**: any x86_64 machine with at least 2 GB RAM (4 GB recommended
  — ClamAV's resident signature set is ~1 GB), 20 GB disk, USB ports.
- **OS**: Debian 13 (Trixie) **minimal install**. During the installer,
  **deselect every desktop environment** — only `SSH server` and
  `standard system utilities` are needed. The script installs a minimal
  X stack itself.
- **Network**: temporary internet access (for `apt` and `freshclam`'s
  initial signature download). After install the station only needs
  outbound HTTP(S) for periodic updates.
- **Privileges**: the installer must run as **root**.

---

## Quick start

On a freshly installed Debian 13 host:

```bash
# 1. Install git (one-shot; the installer adds it permanently too)
apt-get update && apt-get install -y git

# 2. Clone this repository
git clone https://github.com/liamlcn/station-blanche.git /opt/station-blanche
cd /opt/station-blanche

# 3. Run the installer (root)
bash install.sh

# 4. Reboot
systemctl reboot
```

After reboot the machine auto-logs into the `kiosk` user, paints a dark
background and shows the **STATION BLANCHE — Insert a USB key to start
analysis** screen. Plug a stick in — scanning starts automatically.

---

## Architecture

```
                     ┌────────────────────────────────────────┐
                     │             Debian 13 host             │
                     │                                        │
   user plugs USB ─► │ udev rule (99-station-blanche.rules)   │
                     │   │                                    │
                     │   ▼                                    │
                     │ systemd unit station-blanche-scan@sdb  │
                     │   │ runs /usr/local/sbin/              │
                     │   │   station-blanche-scan /dev/sdb    │
                     │   │                                    │
                     │   ├─ for each partition:              │
                     │   │   mount -o ro,noexec,nosuid,nodev  │
                     │   │   clamdscan + yara -C rules.yarc   │
                     │   └─ write /run/station-blanche/status │
                     │                       ▲                │
                     │  inotifywait ─────────┘                │
                     │   │                                    │
                     │   ▼                                    │
                     │ /usr/local/bin/station-blanche-kiosk   │
                     │   (yad fullscreen UI under Openbox)    │
                     └────────────────────────────────────────┘
```

### Components produced by the installer

| Path | Purpose |
|---|---|
| `/usr/local/sbin/station-blanche-scan` | Whole-disk worker: mounts each partition, runs ClamAV + YARA, publishes one verdict. |
| `/usr/local/sbin/station-blanche-update` | `git pull` of the repository + idempotent `install.sh`. |
| `/usr/local/sbin/station-blanche-yara-update` | Pulls `signature-base`, keeps the rule files that compile, builds `/var/lib/station-blanche/yara-rules.yarc`. |
| `/etc/systemd/system/station-blanche-yara-update.{service,timer}` | Weekly YARA update + recompile (Monday 03:00). |
| `/usr/local/bin/station-blanche-kiosk` | Full-screen state-machine UI. |
| `/usr/local/share/station-blanche/logo.png` | Downloaded + resized branding logo. |
| `/home/kiosk/.config/gtk-3.0/gtk.css` | GTK theme (background colour, label colour) applied to all yad windows. |
| `/home/kiosk/.config/openbox/autostart` | Openbox session startup (background, screen blanking off, kiosk launch). |
| `/etc/udev/rules.d/99-station-blanche.rules` | USB insertion trigger, one per **disk** (matches `SUBSYSTEMS=="usb"` to support UAS HDDs). |
| `/etc/systemd/system/station-blanche-scan@.service` | Templated scan unit (one per disk, serialised by a lock). |
| `/etc/apparmor.d/local/usr.sbin.clamd` | Local AppArmor override allowing clamd to read `/mnt/station-blanche/**`. |
| `/etc/systemd/system/station-blanche-reset.service` | Boot-time state reset. |
| `/etc/lightdm/lightdm.conf.d/50-station-blanche.conf` | Auto-login config. |
| `/etc/apt/apt.conf.d/{20auto-upgrades,50unattended-upgrades}` | Auto patching. |
| `/etc/nftables.conf` | Local firewall. |
| `/etc/sysctl.d/90-station-blanche.conf` | IPv6 off + hardening. |
| `/etc/modprobe.d/blacklist-usb-net.conf` | BadUSB-as-NIC blacklist. |
| `/var/log/station-blanche/` | Per-scan logs. |
| `/run/station-blanche/status` | Current UI state (tmpfs). |

---

## Customisation

Copy `install.conf.example` to `install.conf` (ignored by git) and
uncomment what you need:

```bash
KIOSK_USER="kiosk"
KIOSK_BG_COLOR="#0d4b62"
KIOSK_LOGO_URL="https://www.example.org/path/to/logo.png"
KIOSK_LOGO_WIDTH=800
```

| Setting | Effect |
|---|---|
| `KIOSK_USER` | Unprivileged account running the kiosk session (password locked). |
| `KIOSK_BG_COLOR` | Hex colour applied to all yad windows via GTK CSS. |
| `KIOSK_LOGO_URL` | URL fetched at install time (empty by default: generic icon). Logo is resized to `KIOSK_LOGO_WIDTH` px wide using ImageMagick, saved as PNG. |
| `KIOSK_LOGO_WIDTH` | Maximum width of the resized logo (height scales proportionally). |
| `KIOSK_LOGO_PATH` | Local path where the kiosk reads the logo. If the file is missing (e.g. download failed), the UI falls back to the `media-removable` stock icon. |

Idle screen layout (logo on top, content below):

```
       ┌──────────────────────────────────────────┐
       │              [ ORG LOGO ]                │
       │                                          │
       │           STATION BLANCHE                │
       │                                          │
       │  Insérez une clé USB pour lancer         │
       │            l'analyse                     │
       │                                          │
       │   Station: <hostname>   IP: <ip>         │
       │   Signatures: 8.7M   Base: <date>        │
       └──────────────────────────────────────────┘
```

Re-run `bash install.sh` after editing settings — the installer is
idempotent and re-applies everything, including the logo download.

---

## Network recommendations

The station should sit on an **isolated VLAN with no route to the
production network**. The local firewall is defence-in-depth; the
perimeter firewall is the primary control.

Recommended outbound whitelist (perimeter):

| Destination | Port | Purpose |
|---|---|---|
| `deb.debian.org`, `security.debian.org` | 80, 443 | `apt` |
| `*.clamav.net` | 443 | `freshclam` signatures |
| Internal DNS resolver | 53 | name resolution |
| NTP server | 123/udp | accurate clock |

Inbound: only SSH from a dedicated admin / bastion subnet.

For maximum security, run the station **air-gapped** and update ClamAV
signatures by sneakernet (`cvdupdate download` on a connected host →
admin USB stick → manual copy into `/var/lib/clamav/`).

---

## Operations

### Verify the install

```bash
# Firewall active
nft list ruleset

# IPv6 disabled
sysctl net.ipv6.conf.all.disable_ipv6   # → 1

# Services running
systemctl status ssh nftables lightdm clamav-freshclam clamav-daemon

# Only sshd listening
ss -tlnp
```

### Update the install script from Git

The installer is idempotent — re-running it applies any new configuration
without harm:

```bash
station-blanche-update          # = git -C /opt/station-blanche pull --ff-only && bash install.sh
```

The Git repository is the single source of truth: every file the
station uses lives in `files/` at its destination path, and `install.sh`
copies them again on each run. Never edit installed files by hand on the
station: change them in the repository, push, then run the update.

### Test the UI without a real USB stick

```bash
# Force the "scanning" screen
echo -e "state=scanning\nsize=128M\nfs=vfat\npart=1/2" \
    > /run/station-blanche/status

# Force the "incomplete" screen
DETAILS=$(echo "/archive.zip : Heuristics.Encrypted.Zip" | base64 -w0)
echo -e "state=partial\nunscanned=1\nsize=128M\ndetails_b64=$DETAILS" \
    > /run/station-blanche/status

# Force the "clean" screen
echo -e "state=clean\nfiles=42\nsize=128M" \
    > /run/station-blanche/status

# Force the "infected" screen with a fake finding
DETAILS=$(echo "[ClamAV] Win.Test.EICAR_HDB-1 : /eicar.com" | base64 -w0)
echo -e "state=infected\ninfected=1\nfiles=42\nsize=128M\ndetails_b64=$DETAILS" \
    > /run/station-blanche/status
```

### Real-malware test with EICAR

Copy the EICAR test string to a USB stick on a separate machine, then
plug it into the station:

```bash
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
    > /Volumes/MyStick/eicar.com
```

The station must show the red **MENACE DÉTECTÉE** screen.

### Automated end-to-end tests (no physical stick)

`tests/usb-gadget-test.sh` builds disk images and plugs them in as real
USB mass-storage devices through the kernel's `dummy_hcd` +
`g_mass_storage` modules, so the whole chain (udev → systemd → scanner →
verdict) is exercised. Cases: clean stick, ext4 stick with root-only files, EICAR (ClamAV), YARA-only
detection, encrypted ZIP and oversized file (incomplete), two partitions
with one infected (single verdict), blank stick (error).

```bash
sudo bash tests/usb-gadget-test.sh            # all cases
sudo bash tests/usb-gadget-test.sh multipart  # one case
```

Works on a VM: only the stock Debian kernel is needed.

### Reading scan logs

```bash
ls -lt /var/log/station-blanche/
# scan-YYYYMMDD-HHMMSS-sdb.log            — mounts, per-partition summary, errors
# scan-YYYYMMDD-HHMMSS-sdb.log.clamav     — clamdscan output (FOUND / ERROR + summary)
# scan-YYYYMMDD-HHMMSS-sdb.log.yara       — YARA matches
# scan-YYYYMMDD-HHMMSS-sdb.log.threats    — every threat, both engines
# scan-YYYYMMDD-HHMMSS-sdb.log.unscanned  — what could not be inspected
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Blank screen after boot | LightDM failed to start | `systemctl status lightdm`, check `/var/log/lightdm/` |
| UI never appears under Openbox | Kiosk script crashed | inspect `/tmp/kiosk.log` |
| Background colour not applied | Old GTK CSS cached | `systemctl restart lightdm` after editing `KIOSK_BG_COLOR` |
| Logo not shown | Download failed at install time | check `curl -I "$KIOSK_LOGO_URL"`, then re-run `bash install.sh` |
| USB flash drive works, USB hard disk doesn't | UAS USB-SATA bridge → `ID_BUS` is not `usb` | the udev rule matches `SUBSYSTEMS=="usb"` to handle this; verify with `udevadm info --query=property --name=/dev/sdX` |
| NTFS / exFAT stick not mounted | Missing helper packages | `apt install ntfs-3g exfatprogs dosfstools` (the installer does this) |
| "No readable filesystem" error | Stick is raw, unformatted or LUKS-encrypted | nothing can be scanned: the stick must not enter the network |
| Orange "incomplete" screen | Encrypted archive, file beyond `MaxFileSize`/`MaxScanSize`, unreadable file, or missing YARA rules | read `*.log.unscanned`; for YARA run `station-blanche-yara-update` |
| Scan never finishes | Huge stick + many small files | raise or lower the `Max*` limits in `/etc/clamav/clamd.conf` (oversized files are then reported as incomplete) |
| Signature updates fail | Firewall blocks outbound 443 | check the perimeter whitelist |
| SSH login refused | nftables rate-limit hit | wait one minute, then reconnect |
| `useradd: command not found` when running script | Reached root via `su` (no `-l`), so `/usr/sbin` missing from PATH | Use `su -` next time. The script also forces a sane PATH itself. |
| Scan finishes instantly with "Total errors: <large number>" and 0 infected | AppArmor blocking clamd from `/mnt/station-blanche/**` | The installer drops the override at `/etc/apparmor.d/local/usr.sbin.clamd`. Verify with `cat /etc/apparmor.d/local/usr.sbin.clamd` and reload: `apparmor_parser -r /etc/apparmor.d/usr.sbin.clamd && systemctl restart clamav-daemon` |
| `clamdscan: command not found` | Missing `clamdscan` package | The installer adds it. To repair: `apt install -y clamdscan` |

---

## Security architecture (defense in depth)

The station applies six independent layers of protection. A failure in
one layer does not compromise the others.

### Layer 1 — USB hardware

- Kernel modules that let a USB device impersonate a network adapter
  (CDC-Ethernet, RNDIS, NCM, EEM, iPhone tethering, AX88179, R8152,
  ASIX) are blacklisted via `/etc/modprobe.d/blacklist-usb-net.conf`.
  Defeats BadUSB-as-NIC attacks like PoisonTap that hijack the default
  route.
- The udev rule fires once per USB **disk**; the scanner then walks
  every partition carrying a recognised filesystem. Raw, unformatted or
  LUKS sticks give an explicit error screen.

### Layer 2 — Mount safety

Every USB partition is mounted with `ro,noexec,nosuid,nodev,nodiratime`:

| Flag | Effect |
|---|---|
| `ro` | No writes can ever go back to the stick |
| `noexec` | Binaries dropped on the FS cannot be executed |
| `nosuid` | setuid bits ignored |
| `nodev` | Device special files on the FS ignored |
| `nodiratime` | No atime updates (perf + avoids unintended writes) |

NTFS volumes use the in-kernel `ntfs3` driver with fallback to ntfs-3g
(FUSE) for compatibility.

### Layer 3 — Scanner confinement

- **ClamAV daemon** runs under its default Debian **AppArmor profile in
  enforce mode**, extended with a local override
  (`/etc/apparmor.d/local/usr.sbin.clamd`) that opens **only**
  `/mnt/station-blanche/**`. A compromise of a ClamAV parser cannot
  read `/etc/shadow`, `/home`, `/root`, or any other sensitive path.
- **Two-engine detection** :
  - ClamAV signatures, updated 24×/day via `freshclam`.
  - YARA pattern rules: a baseline of USB-oriented rules plus the
    full Florian Roth `signature-base`, filtered to the files that
    compile against the local YARA binary and compiled into a single
    `yara-rules.yarc` (each file in its own namespace). A weekly timer
    pulls, filters and recompiles.
  - `AlertExceedsMax` and `AlertEncrypted` are enabled in `clamd.conf`:
    what ClamAV cannot open is reported, and turns the verdict into
    **incomplete** instead of clean.
- Both engines run **100% locally** — no file content is ever sent to
  VirusTotal, JoeSandbox, Hybrid-Analysis, or any other cloud service.

### Layer 4 — Host hardening

- **IPv6 disabled entirely**, IPv4 forwarding off — the station never
  routes.
- **Reverse-path filtering, anti-spoofing, log_martians** enabled.
- ICMP redirects and source routing **refused**.
- The kiosk user has a **locked password** — no interactive login
  possible, even at the console.
- **`unattended-upgrades`** for the Debian `security` and
  `stable-updates` channels, with automatic 04:00 reboot if a
  kernel/libc package requires it.

### Layer 5 — Network

- Local **`nftables`** with **default-DROP** policy on `input`,
  `forward`, `output`.
- Outbound whitelist limited to DNS (53), NTP (123), HTTP/HTTPS
  (80, 443) — just enough for `apt` and `freshclam`.
- Inbound limited to SSH (22), **rate-limited to 4 new connections /
  minute / IP** (anti-bruteforce).
- Recommended perimeter: isolated VLAN with **no route to the production
  LAN**, perimeter firewall enforcing the same whitelist by FQDN.
- **Air-gap mode supported**: ClamAV signatures can be updated via
  sneakernet (`cvdupdate download` on an internet-connected host →
  admin USB → manual copy to `/var/lib/clamav/`).

### Layer 6 — Data confidentiality

- **No file content ever leaves the station.** Only signature databases
  enter; scan results stay on local disk.
- Scan logs (`/var/log/station-blanche/`) contain file **paths** and
  **verdicts**, not file contents.
- The status file in tmpfs (`/run/station-blanche/status`) is **volatile
  and reset to `idle` on boot** — no persistent UI state leakage.
- The mount is **read-only**, so the station can never write back to
  the user's USB (no risk of contaminating the source).

---

## Residual risks and known limitations

- **Filesystem driver vulnerabilities.** Parsing NTFS/exFAT/FAT
  requires kernel code. A 0-day in `ntfs3` would execute in kernel
  context and bypass every userspace mitigation. `unattended-upgrades`
  keeps the kernel patched, but the residual risk is real for
  state-actor-level threats.
- **Signature gaps.** ClamAV + YARA may miss zero-day malware or
  sophisticated targeted attacks. A clean verdict is *presumption of
  innocence*, not absence of evidence.
- **Raw / LUKS / unformatted sticks are not scanned** — there is
  nothing for the engines to read; the station shows an error.
- **Incomplete is not clean.** Password-protected archives cannot be
  inspected by any engine; the station flags them, the decision to
  accept the content belongs to the IT team.
- **Outbound exception for updates.** The local firewall allows
  HTTPS/HTTP to anywhere. If an exploit obtains root on the station,
  it could exfiltrate via the same channel. The perimeter firewall
  must whitelist only the legitimate update servers (`deb.debian.org`,
  `security.debian.org`, `*.clamav.net`) to close this gap.
- **Operator behaviour matters.** A user who plugs a stick straight
  into a production PC because "it's just my CV" defeats the entire
  system. Train users and post the procedure visibly next to the
  station.

> **Design note** — we experimented with `PrivateNetwork=yes` on the
> scan systemd unit for additional sandboxing. It was dropped because
> the resulting private mount namespace prevented `clamd` from seeing
> the USB content, breaking scanning entirely. The combination of
> AppArmor + nftables + perimeter VLAN provides equivalent practical
> isolation without that breakage.

---

## Project layout

```
station-blanche/
├── install.sh              # installer (run as root on Debian 13), idempotent
├── install.conf.example    # optional local settings (copy to install.conf)
├── files/                  # every installed file, at its destination path
│   ├── etc/…               # udev, systemd units, nftables, sysctl, AppArmor, apt
│   └── usr/local/…         # scanner, YARA updater, station updater, kiosk UI
├── tests/
│   └── usb-gadget-test.sh  # end-to-end tests with emulated USB sticks
└── docs/
    └── MANUEL_TECHNICIEN.md  # French technician manual
```

Lint: `shellcheck install.sh files/usr/local/*bin/* tests/*.sh`
