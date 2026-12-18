# USBKeylogger-Next

A modified USB hardware keylogger based on **two CH9350L chips and an ESP-07S (ESP8266)**. It sits between a computer and a wired keyboard, preserves HID forwarding, records keystrokes, and adds a Wi-Fi console, log management, encrypted push, keyboard LED monitoring, and authenticated web OTA.

[**English**](readme.md) | [**中文**](readme_cn.md) | [Releases](https://github.com/zzqsld/USBKeylogger-Next/releases) | [Manufacturing files](#manufacturing-files) | [Build and flash](#build-and-flash)

> **Responsible use**: test and deploy this device only on hardware you own or are explicitly authorized to administer. Do not use it for unauthorized input collection, covert surveillance, or privacy invasion. Check applicable laws and organizational policies before deployment.

![Assembled USBKeylogger-Next](Hardware/USBKeylogger-Next/images/assembled.jpg)

## Contents

- [What this version adds](#what-this-version-adds)
- [Feature overview](#feature-overview)
- [Hardware and data path](#hardware-and-data-path)
- [Quick start](#quick-start)
- [Web console](#web-console)
- [Wi-Fi configuration](#wi-fi-configuration)
- [Logging and encrypted push](#logging-and-encrypted-push)
- [Keyboard LED features](#keyboard-led-features)
- [Web security and configuration backup](#web-security-and-configuration-backup)
- [Web OTA](#web-ota)
- [Password recovery and factory reset](#password-recovery-and-factory-reset)
- [Build and flash](#build-and-flash)
- [Manufacturing files](#manufacturing-files)
- [Repository layout](#repository-layout)
- [Verification and limitations](#verification-and-limitations)
- [Open-source notices](#open-source-notices)

## What this version adds

- Monitors both uplink keystroke frames and downlink LED frames between the CH9350L pair.
- Chinese-first console, diagnostics, raw HID inspection, and log filtering/export.
- Plain text, detailed event, and raw HID logging modes; US, UK, German, and French layouts.
- Three prioritized STA networks, asynchronous scan/test, AP channel selection, and optional static IP.
- Incremental push after 5 seconds idle, resume offsets, exponential retry, LED push retry, and optional HMAC.
- Password-only random sessions, login throttling, logout, and POST + CSRF protection.
- Web OTA, configuration backup/restore, first-boot wizard, and five-cycle power recovery.
- LED receive management, success statistics, and a lock-only mode that does not store data frames.
- EasyEDA Pro source, Gerber, BOM, pick-and-place data, and PCB images for the modified board.

The firmware compatibility version remains `1.3.1`; the independent build ID is `2026.12.18-security`. Keeping the original version avoids the legacy cross-version data wipe.

## Feature overview

### Keystroke logging

- Parses standard 8-byte HID keyboard reports, modifiers, letter case, keypad keys, and common shortcuts.
- Reads the real Num Lock, Caps Lock, and Scroll Lock states and corrects letter case using downlink heartbeats.
- Records keypad navigation keys correctly when Num Lock is off.
- Three logging modes:
  - **Plain text**: original compact format.
  - **Detailed events**: timestamps, boot session IDs, lock keys, shortcuts, and idle gaps.
  - **Raw HID**: complete 8-byte reports with timestamps and session IDs.
- US, UK, German, and French layouts; changes affect new log entries only.
- Random session ID per boot plus daily/lifetime key and activity statistics.

### Logs and diagnostics

- Paged log viewer with keyword, date, boot-session filters, and automatic refresh.
- Download active or rotated logs as TXT/CSV.
- Clear keyboard, LED, or all logs with confirmation.
- Diagnostics include:
  - Recent keys, modifiers, HID reports, and the last 12 raw CH9350 frames.
  - Last uplink/downlink activity, invalid HID, checksum, and LED decoder errors.
  - Free memory, flash, reset reason, uptime, push offsets, and health alerts.
- Diagnostic frames use a RAM ring buffer and never touch flash.

### Wi-Fi and remote push

- Simultaneous AP + STA operation.
- Three preferred networks with automatic failover and periodic return to the primary network.
- Asynchronous Wi-Fi scan, SSID selection, and temporary pre-save connection tests.
- AES-128-CBC encrypted push through ntfy.sh or a custom HTTP endpoint.
- Incremental push after 5 seconds idle; independent full-log boot and scheduled push.
- Failed deliveries remain queued and retry with 5-second to 5-minute exponential backoff.
- Optional HMAC-SHA256 integrity headers, disabled by default for compatibility.
- Low-storage, serial-error burst, and extended Wi-Fi outage alerts.

### Web and OTA security

- First-boot wizard requires a new hotspot password; the second web password is optional.
- Password-only login using a random 24-hour session cookie; no username.
- Five consecutive failures from one IP block login for five minutes.
- Settings, clearing, reboot, and factory reset require POST + CSRF validation.
- Firmware upload is available only through the authenticated web console. The independent ArduinoOTA listener and separate OTA password have been removed.
- Configuration export can include or exclude hotspot, web, ntfy, bearer, and AES secrets.

## Hardware and data path

The current manufacturing board is a modified compact V1 design:

| Component | Quantity | Purpose |
|---|---:|---|
| CH9350L | 2 | Computer-side USB Device and keyboard-side USB Host HID/UART conversion |
| ESP-07S | 1 | Frame parsing, storage, Wi-Fi, web console, push, and OTA |
| AMS1117-3.3 | 1 | 3.3 V logic supply |
| 100 nF capacitors | 4 | Decoupling |
| 1 µF capacitors | 2 | Supply filtering |
| USB-A male/female | 1 each | Computer and keyboard connections |

```text
Computer USB
     │
     ▼
Computer-side CH9350L (USB Device)
     │  Paired UART frames
     ├───────────────┬────────────────┐
     │               │                │
     │ pin 28        │ pin 27         │
     │ uplink keys   │ downlink LEDs  │
     ▼               ▼                ▼
ESP GPIO3        ESP GPIO4      Keyboard-side CH9350L (USB Host)
hardware RX      software RX                  │
                                              ▼
                                         Wired keyboard
```

- **Uplink**: keystroke frames travel from computer-side CH9350L pin 28 to ESP GPIO3.
- **Downlink**: LED `0x12` frames travel from computer-side CH9350L pin 27 to ESP GPIO4.
- ESP TX is not connected to the CH9350 control path. This hardware **cannot inject keystrokes or actively control keyboard LEDs**.
- `UART_9350` remains available for passive USB-TTL probing. Use a common ground and avoid driving the tapped signal.

> Original V1/V2 files remain in `Hardware/V1/` and `Hardware/V2/`. New features target the modified board in `Hardware/USBKeylogger-Next/`.

## Quick start

### 1. Connect

1. Plug the keyboard into `KEYBOARD`.
2. Plug `HOST` into the computer.
3. The computer should see a normal USB keyboard while the ESP starts its hotspot.

### 2. First-boot wizard

With a fresh configuration, the default hotspot is:

- SSID: `USBKeylogger_XXXXXX` (last six MAC characters)
- Password: `12345678`

A configuration page may open automatically after joining. You can also visit:

- `http://192.168.5.1`
- `http://usbkeylogger.local` on mDNS-capable clients

The wizard asks you to:

1. Change the hotspot name and default password.
2. Optionally set a second web password. Leave it empty for direct console access after joining the hotspot.
3. Save, reboot, and reconnect to the new hotspot.

Passwords cannot be recovered. See [Password recovery and factory reset](#password-recovery-and-factory-reset).

## Web console

| Page | URL | Purpose |
|---|---|---|
| Home | `/` | Storage, push, AP/STA, OTA, lock keys, time, and key statistics |
| Keylog | `/log` | Pagination, search, date/session filters, and refresh |
| Log download | `/logDownload` | Active/rotated logs as TXT or CSV |
| Diagnostics | `/diag` | UART, HID, memory, raw frames, and health alerts |
| Raw frame CSV | `/diag.csv` | Recent diagnostic frame export |
| LED receive | `/ledrx` | Lock state, success rate, last frame, HEX/ASCII table |
| Settings | `/settings` | Networks, logs, push, security, OTA, and backup |

The console defaults to Chinese and also supports English and Russian.

## Wi-Fi configuration

### Scan and test

Under **Settings → General → Station networks**:

1. Select **Scan and choose**, then click an SSID.
2. Enter its password and select **Test connection (not saved)**.
3. The asynchronous test waits up to 15 seconds. Test credentials are not written to flash, and the previous network is restored.
4. Save and reboot after a successful test.

### Multiple networks and static IP

- Network 1 is primary; networks 2 and 3 are backups.
- Failed connections rotate through configured entries. A backup connection retries the primary every 10 minutes.
- AP channel is selectable from 1–13 and defaults to 2.
- DHCP is the default. Static mode requires IP, gateway, and subnet; DNS is optional.
- Static settings apply to all STA entries. Do not reuse them across routers with incompatible subnets.

The UI reports actual `wl_status_t` values such as SSID unavailable, wrong password, connection failure/lost, and timeout. It does not invent low-level reason codes unavailable on ESP8266.

## Logging and encrypted push

### Delivery methods

- **ntfy.sh**: server URL plus a random topic.
- **Custom HTTP**: endpoint URL with optional Bearer Token.
- Payloads remain `AES128CBC:<Base64>` and can be decrypted locally with `KeylogDecrpyt.html`.
- HTTP carries AES ciphertext. Keep the AES key, ntfy topic, and subscription URL private.

### Delivery policies

| Policy | Behavior |
|---|---|
| Idle incremental | Sends unacknowledged data after 5 seconds without new input |
| Full boot push | Enabled by default; resends the complete log from the oldest slot |
| Resume | With full boot push disabled, resumes from the last server-acknowledged offset |
| Scheduled full push | Resends the full log at the configured minute interval; 0 disables it |
| Failure retry | Backs off 5, 10, 20, 40… seconds up to 300 seconds |
| LED retry | LED queues clear only after successful delivery |

Disable full boot push if the receiver only wants new data and should not receive duplicates after every reboot.

### Optional HMAC

When enabled, the firmware computes HMAC-SHA256 over the **decrypted plaintext** and adds:

```text
X-Payload-HMAC-SHA256: <64 lowercase hex characters>
```

HMAC uses the same raw 16-byte key as AES. Disabled mode is fully compatible with the legacy payload. Receivers must verify this header themselves.

### Open-hotspot probing

Optional fallback scans open networks when STA push is unavailable. Open networks are untrusted: AES protects payload contents, but traffic analysis, forged responses, and blocking remain possible. Enable only if you accept that risk.

## Keyboard LED features

### Lock-key state

Num, Caps, and Scroll states are used to:

- Distinguish uppercase and lowercase input.
- Interpret keypad navigation keys when Num Lock is off.
- Display current lock state in the console.

### LED downlink frames

A PC can change LEDs with HID Output Reports, and the firmware decodes those changes from downlink frames. Frames include a preamble, start byte, length, payload, CRC8, and end byte.

CH9350 LED state typically arrives with a roughly 1-second heartbeat, so this version uses a **timing-independent, symbol-driven protocol**, not timed Manchester encoding:

| Mode | Data bits | Clock bit | Recommended symbol hold |
|---|---|---|---|
| 3 LEDs | Num, Caps | Scroll toggles every symbol | ≥1.5 s |
| 2 LEDs | Num | Caps toggles every symbol | ≥1.5 s |

Payload size is 1–64 bytes. See [`docs/led_channel.md`](docs/led_channel.md) for the protocol.

Sender examples (Python 3 + pyhidapi):

```bash
# Send Hello using three LEDs
python tools/led_sender.py --vid 0x1a2c --pid 0x0b2a 48656C6C6F

# Send a file using two LEDs
python tools/led_sender.py --vid 0x1a2c --pid 0x0b2a --lamps 2 --file payload.bin

# Offline decoder tests
python tools/led_rx_selftest.py
```

Console modes:

- **Record and display frames**: stores LED logs, displays HEX/ASCII, and pushes if configured.
- **Lock state only**: keeps lock state and success/error statistics but does not store or push data frames.

Error statistics are written at most once per minute and only when changed, with another save on orderly reboot.

> This channel is very slow, and wireless keyboards may ignore or delay LED output reports. LEDs flash during transfer, and manual lock-key changes abort the current frame.

## Web security and configuration backup

### Login and logout

- If a web password is configured, it is required after joining the hotspot and before opening the console.
- No username or `admin` account is required.
- A random session cookie is bound to the client IP and expires after 24 hours.
- Five consecutive failures from one IP cause a five-minute lockout.
- **Logout** immediately invalidates the current session.

### Configuration backup and restore

Under **Settings → System → Configuration backup and restore**:

- **Export without secrets** is suitable for sharing or ordinary backup.
- **Full export with secrets** includes hotspot, web, ntfy topic, bearer token, and AES key; store it securely.
- Restore can include or exclude secrets from the file.
- Files are validated, atomically written, and applied after reboot.

## Web OTA

1. Open **Settings → System → Web OTA**.
2. Select a `.bin` file. Supported browsers show size and SHA-256; the device independently hashes the uploaded bytes.
3. Watch upload progress and do not remove power.
4. The device reboots after a successful update.

The build is shown as `v1.3.1 / 2026.12.18-security`. No separate OTA password exists. A logged-in console is required; if web authentication is disabled, console access is sufficient.

The independent ArduinoOTA/espota listener is disabled and cannot bypass web authentication.

## Password recovery and factory reset

### Recovery that keeps logs

The board has no hardware reset button. If the hotspot or web password is forgotten:

1. Unplug and reconnect power **5 times** quickly.
2. Keep each power-on period below **20 seconds**.
3. The firmware deletes the configuration and restarts the first-boot wizard.

The hotspot returns to `USBKeylogger_XXXXXX / 12345678`. **Keylogs, push state, and historical data are preserved.** Reconfigure the hotspot afterward.

### Erase everything

**Factory reset** in the authenticated console deletes configuration, all keylogs, LED logs, statistics, sequence numbers, and push state. It is irreversible and differs from power-cycle recovery.

## Build and flash

### PlatformIO (recommended)

Install PlatformIO Core and run from the repository root:

```bash
pio run -e esp12e
```

Output:

```text
.pio/build/esp12e/firmware.bin
```

Serial upload:

```bash
pio run -e esp12e --target upload --upload-port COM5
```

On Windows:

```bat
:: Upload, building first if no firmware exists
flash_esp07s.bat COM5

:: Force a rebuild before upload
flash_esp07s.bat -b COM5
```

The script calls PlatformIO and leaves the firmware unchanged. Manually enter ESP-07S download mode if the programmer lacks automatic reset circuitry.

### Arduino IDE

Open `USBKeylogger.ino/USBKeylogger/USBKeylogger.ino` and select **Generic ESP8266 Module**:

| Option | Setting |
|---|---|
| CPU | 80 MHz |
| Flash | 4MB (FS:3MB, approximately 512KB OTA) |
| Flash Mode | DOUT |
| lwIP | v2 Lower Memory |
| Debug | Disabled / None |
| Upload Speed | 115200; higher if stable |

Dependencies: ESPAsyncTCP, ESPAsyncUDP, ESPAsyncWebServer, and ESPAsyncDNSServer. PlatformIO installs them from `platformio.ini`.

### Frontend build

After changing `USBKeylogger.ino/common_fixed.js`, regenerate its gzip resource:

```bash
cd USBKeylogger.ino
python rebuild_html_h.py
```

Return to the repository root and run `pio run -e esp12e`. Editing ordinary HTML strings in `html.h` does not require JS compression.

## Manufacturing files

Current files are in [`Hardware/USBKeylogger-Next/`](Hardware/USBKeylogger-Next/):

| File | Purpose |
|---|---|
| `USBKeylogger-Next.epro2` | Current EasyEDA Pro schematic and PCB project |
| `PCB_键盘记录器_2025-10-05.epro2` | Earlier PCB project backup |
| `Gerber_USBKeylogger-Next_2026-12-18.zip` | Gerber, drill, and flying-probe manufacturing data |
| `BOM_Schematic1_USBKeylogger-Next_2026-12-18.xlsx` | Schematic bill of materials |
| `PickAndPlace_USBKeylogger_Next_2026_12_18.xlsx` | Pick-and-place coordinates, side, and rotation |
| `images/assembled.jpg` | Assembled board photograph |
| `images/pcb-top.png` | Top render |
| `images/pcb-bottom.png` | Bottom render |

### Top and bottom renders

| Top | Bottom |
|---|---|
| ![PCB top](Hardware/USBKeylogger-Next/images/pcb-top.png) | ![PCB bottom](Hardware/USBKeylogger-Next/images/pcb-bottom.png) |

Verify the outline, USB orientation, ESP-07S footprint, CH9350L package, and current schematic before ordering. Pick-and-place rotations follow the EasyEDA export.

> **CH9350L batch warning**: the upstream project documented chips that continuously repeat a key after a long press. Replace the chip batch if this occurs and validate the data path with a known-good keyboard first.

## Repository layout

```text
USBKeylogger-Next/
├── USBKeylogger.ino/
│   ├── USBKeylogger/
│   │   ├── USBKeylogger.ino          # ESP8266 firmware
│   │   ├── html.h                   # HTML templates and gzip frontend
│   │   └── favicon.h
│   ├── common_fixed.js              # CSS, i18n, and UI logic
│   └── rebuild_html_h.py            # Frontend resource generator
├── Hardware/
│   ├── USBKeylogger-Next/           # Modified design and manufacturing files
│   ├── V1/                          # Original compact hardware
│   └── V2/                          # Original USB Hub hardware
├── tools/
│   ├── led_sender.py                # PC LED sender reference
│   ├── led_channel_probe.py         # Passive UART probe
│   └── led_rx_selftest.py           # Offline decoder tests
├── docs/led_channel.md              # LED protocol
├── flash_esp07s.bat                 # Windows flash helper
├── KeylogDecrpyt.html               # Local AES decryptor
├── platformio.ini
├── TODO.md                          # Feature checklist and verification record
└── LICENSE
```

## Verification and limitations

Completed for this revision:

- `pio run -e esp12e` passes.
- `node --check common_fixed.js` passes.
- `python tools/led_rx_selftest.py` returns `ALL PASS`.
- The release binary is newer than the source, and `Version` remains `1.3.1`.

**Compilation and offline tests are not hardware validation.** Test these items on the assembled board:

1. Both CH9350 paths, key logging, and lock-key state.
2. Captive portal, manual IP access, login/logout, and throttling.
3. Three-network failover, static IP, scan, and connection tests.
4. Log rotation, power-loss resume, server acknowledgement, and HMAC.
5. Real LED frames, persistent error counters, and lock-only mode.
6. Web OTA, configuration restore, and five-cycle recovery.

Additional limitations:

- Consumer-control, multimedia, and vendor-specific HID reports are not necessarily decoded.
- The ESP cannot inject HID reports or actively drive keyboard LEDs through CH9350.
- LED downlink is unsuitable for large files or real-time control.
- Some wireless keyboard LED power-saving behavior is incompatible.
- Public ntfy retention depends on the service; self-host for long-term storage.

## Open-source notices

- Modified repository: <https://github.com/zzqsld/USBKeylogger-Next>
- Upstream project: <https://github.com/Push3AX/USBKeylogger>
- Upstream hardware: <https://oshwhub.com/ant-project/USBKeylogger>
- License: GNU GPL v3; see [`LICENSE`](LICENSE).

Upstream attribution and licensing are retained. Distributed firmware or hardware derivatives must continue to satisfy GPL v3 source-availability requirements.
