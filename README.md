<p align="center">
  <img src="docs/images/banner.svg" alt="SSH Manager: SSH sessions, tunnels and files, one encrypted vault" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPLv3-blue.svg" alt="License: GPL v3"></a>
  <img src="https://img.shields.io/badge/version-1.2.0-2f81f7.svg" alt="Version 1.2.0">
  <img src="https://img.shields.io/badge/Qt-6-41cd52.svg" alt="Qt 6">
  <img src="https://img.shields.io/badge/C%2B%2B-17-00599c.svg" alt="C++17">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey.svg" alt="Platforms: Windows, Linux">
</p>

<p align="center">
  <a href="#download"><b>Download</b></a> ·
  <a href="#features"><b>Features</b></a> ·
  <a href="#building-on-linux"><b>Build</b></a> ·
  <a href="#getting-started"><b>Getting started</b></a> ·
  <a href="ROADMAP.md"><b>Roadmap</b></a>
</p>

**SSH Manager** is a desktop SSH session manager for **Windows** and **Linux**, written in
C++17 with **Qt 6** and **QTermWidget** on top of the system **OpenSSH** client.

Connections, passwords, private keys and TOTP secrets live in one vault encrypted with
AES-256-GCM and protected by a master password. Sessions open in tabs, MDI windows, split
panes or separate windows with a full terminal. Around them, the app has the tools you
usually reach for with SSH: a file panel that follows the shell, tunnels run as services,
tmux sessions that survive disconnections, batch commands, snippets, a monitoring bar and
keyword highlighting.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/main-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/main-light.png">
  <img src="docs/images/main-dark.png" alt="Main window: connection tree, Files panel following the shell folder, a session with keyword highlighting and the monitoring bar">
</picture>

<p align="center"><sub>Connection tree, Files panel following the shell's folder, keyword highlighting and
the server monitoring bar. Every screenshot shows the real app against a test server.</sub></p>

## Highlights

|  |  |
|---|---|
| 🔐 **One encrypted vault**: connections, passwords, keys and TOTP secrets in a single AES-256-GCM file, with auto-lock, rotated backups and a credential audit. | 🧭 **Command palette** (`Ctrl+K`): every connection, command, snippet and local shell, plus `user@host:port` for throwaway sessions. |
| 🪟 **Your layout**: tabs or MDI, split panes, detachable windows for a second monitor, full screen with `F11`. | ♻️ **Sessions that survive**: tmux on the server, automatic reconnection after network drops, sessions reopened at the next start. |
| 📁 **Files next to the terminal**: SFTP panel that follows `cd`, a two-pane transfer window with a parallel queue and resume. | 📊 **Server at a glance**: CPU, load, memory, disk and network under each session; errors, warnings and successes highlighted in the output. |

### Split panes and monitoring

<p align="center">
  <img src="docs/images/split-dark.png" alt="Three split panes of the same server, each with its own monitoring bar" width="100%">
</p>

### Command palette

<p align="center">
  <img src="docs/images/palette-dark.png" alt="Ctrl+K command palette listing connections, snippets, local shells and commands" width="100%">
</p>

### Connections and security

<table>
  <tr>
    <td width="50%"><img src="docs/images/connection-dark.png" alt="Connection editor: server, authentication and second factor"></td>
    <td width="50%"><img src="docs/images/connection-terminal-dark.png" alt="Connection editor: startup command, Files panel follow, tmux and logging"></td>
  </tr>
  <tr>
    <td align="center"><sub>Password, key or agent authentication, with an optional second factor (OTP or built-in TOTP)</sub></td>
    <td align="center"><sub>Per-connection startup command, folder following, tmux and logging</sub></td>
  </tr>
  <tr>
    <td colspan="2"><img src="docs/images/audit-dark.png" alt="Credential audit: weak, reused and old passwords, missing keys"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub>Credential audit: weak, reused or old passwords and risky keys, with SHA256 fingerprints. Nothing secret is shown.</sub></td>
  </tr>
</table>

### Settings

<p align="center">
  <img src="docs/images/settings-dark.png" alt="Settings window: reconnection, monitoring bar, keyword highlighting and logging" width="60%">
</p>
<p align="center"><sub>Preferences live in one window (<code>Ctrl+,</code>), out of the ribbon; every option explains what it does.</sub></p>

## Download

| Platform | Package |
|---|---|
| **Windows 10 1809+ / 11 (x64)** | `SSHManager-1.2.0-win64.zip` from the [Releases](https://github.com/fpistonesi/ssh-manager/releases) page: portable, no installation, no administrator rights |
| **Linux** | build from source, see [Building on Linux](#building-on-linux) |
| **macOS** | untested, see [Building on macOS](#building-on-macos-untested) |

On Windows, unzip the archive and run `SSH Manager\sshmanager.exe`. The only requirement is the
OpenSSH client that ships with Windows (*Settings › Optional features › OpenSSH Client*). Put a
`vault.db` next to the executable to carry everything on a USB stick (see
[Portable mode](#portable-mode)).

## Features

### Vault and security
- Single encrypted vault (`vault.db`) for connections, credentials and private keys:
  AES-256-GCM, with the key derived through PBKDF2-HMAC-SHA256 (600,000 iterations, random salt).
- Master password, which can be changed (re-encrypted with a new key and salt).
- Auto-lock after inactivity (1–60 minutes or never) and manual lock with `Ctrl+Shift+L`
  (`Ctrl+L` outside the terminal). On lock, sessions are closed and decrypted data is wiped
  from memory.
- Private keys can be imported into the vault, so they never sit unencrypted on disk.
- Automatic, rotated backups of the encrypted vault (daily, and before imports and password
  changes), optionally to a synced folder, with a restore that checks the backup first.
- Credential check (*Vault › Security*): weak, reused, old or unused passwords; missing,
  obsolete (DSA, short RSA), passphrase-less or shared keys; every key with its type, size and
  SHA256 fingerprint. Nothing secret is shown, nothing is asked.
- Host key verification on first connection (SHA-256 fingerprint) and a known-hosts manager
  that shows the fingerprint, first-seen date and the connections that use each key.

### Connections
- Tree of folders and connections with:
  - search and filters (favourites, tags);
  - drag-and-drop reordering, or natural alphabetical sorting;
  - optional Destination, Favourite (★) and Tags columns.
- Authentication by password, private key (with passphrase) or ssh-agent.
- Two-factor authentication: keyboard-interactive prompts (OTP, Duo, password change) are
  shown in a dialog with the server's text, or TOTP codes are generated from a secret stored
  in the vault (Base32 or `otpauth://` URI). A stored password is sent only once per
  connection attempt; retries are asked, never replayed.
- Recursive jump hosts: each hop is another saved connection with its own credentials.
- Per-connection SSH options: compression, agent forwarding, X11 forwarding (to an X server
  such as VcXsrv on Windows), keepalive, and extra `-o` options. Options that run local
  programs or load libraries (`ProxyCommand`, `LocalCommand`, `PKCS11Provider`, …) are
  refused, also when they come from an imported archive.
- Command palette (`Ctrl+K`, or the *Search or connect* field on the tab row) with fuzzy
  search over connections, every command of the app (theme, language, panels and tree sorting
  included, with their on/off state; commands that cannot run now are listed greyed with the
  reason), snippets, local shells and recent hosts. Typing `user@host:port` opens a throwaway
  session.
- Selective export and import of encrypted archives, to share a few hosts with a colleague.
  Credentials are optional, and you choose how to handle duplicates.
- OpenSSH interoperability:
  - import and export of `~/.ssh/config` (`Host *`, wildcards, `Include`, `ProxyJump` and forwards);
  - key generation with `ssh-keygen` (ed25519 or RSA 4096);
  - an `ssh-copy-id`-style "copy public key to host".
- Import of PuTTY saved sessions, from this computer's registry or from a `.reg` export
  (port forwardings and SSH proxies included).

### Sessions and terminal
- Tabbed or MDI view, with dockable panels whose layout is saved; full screen for the active
  session (`F11`); any session can be detached into its own window (another monitor, say)
  and reattached without restarting it (`Ctrl+Shift+D`).
- Split windows: another session of the same connection side by side (`Alt+Shift+Right`) or
  below (`Alt+Shift+Down`), combinable into a grid; the focused pane is outlined.
- Local terminal with a choice of shell: Command Prompt, Windows PowerShell, PowerShell 7, each
  WSL distribution and Git Bash on Windows; the shells of `/etc/shells` on Linux.
- Session end bar showing the reason, exit code and duration, with one-click **Reconnect**.
- Keyword highlighting (*Sessions › Terminal › Highlight*, on by default): errors in red,
  warnings in amber, success messages in green, with regular-expression rules editable in
  *Settings*; only the drawing changes, so copy, search and logs keep the plain text (needs
  qtermwidget patch 0005).
- Optional monitoring bar under each SSH session (*Settings › Sessions*, off by default): the
  server's CPU, load, memory, root disk, network and logged-in users every 5 seconds, from a
  second ssh connection per session (the server's logs show it as one more login). It never
  asks anything: no host key questions, no retries after a refused login, not used when the
  verification code is typed by hand.
- Persistent sessions with tmux (per connection): the session keeps running on the server
  when the connection drops, and Reconnect attaches to it again.
- Automatic reconnection after network failures (not after a logout or an authentication
  error), with a countdown you can cancel and growing waits.
- Reopen at startup: after quitting, a lock or a crash, the next unlock offers to reopen the SSH
  sessions that were open, reattaching to their tmux sessions. Only connection ids and tmux
  names are kept in the settings, never credentials.
- Broadcast input to several sessions at once (`Ctrl+Shift+B`).
- Snippets with variables (`${host}`, `${user}`, `${port}`, …) and per-host command history.
- Scrollback search, clickable links, copy-on-select, and activity/bell indicators.
- Session logging to plain-text files with a timestamp on every line (per connection, by
  tag, for every session, or started by hand), optional deletion after a number of days, and
  "Save output" for the scrollback.
- Light, dark and system themes, switched live.
- A compact ribbon with four tabs (Connections, Sessions, View, Vault): rarely used choices
  sit in menus (*Manage*, *Arrange*, *Panels*, *Import*, *Export*, *Backup*), preferences in a
  *Settings* window (`Ctrl+,`), help and the shortcut list behind the **?** of the tab row.
  The ribbon can be collapsed to its tab row (`Ctrl+F1` or a double click on a tab); a click
  on a tab then shows its commands over the content.
- Title bar integrated into the ribbon (*Settings › General*, on by default):
  - on Windows the tab row drags the window and holds the minimize, maximize and close buttons,
    while borders, shadow, Snap, Snap Layouts and the system menu stay native;
  - on macOS (Qt 6.9+, untested) the tabs sit in the title bar next to the traffic lights.
- English and Italian user interface.

### Tools
- **File transfer** (`Ctrl+Shift+U`) over SFTP: a two-pane browser with a parallel queue,
  resume and retry, rename, delete and chmod, drag and drop, editing remote files with a
  local editor, and bookmarks.
- **Files panel**: the same features in a dock that follows the active session, showing the
  server's files next to the terminal; double-click to receive, drop files to send. With
  "Follow" on, it goes to the folder the remote shell is in after each `cd` (OSC 7; a
  per-connection option sets this up in bash, also inside tmux 3.3+; needs qtermwidget patch
  0004).
- **Tunnels**:
  - local (`-L`), remote (`-R`) and dynamic SOCKS (`-D`);
  - run as background services with status, automatic restart and a tray icon;
  - optionally started when the app opens.
- **Batch execution** (`Ctrl+Shift+E`): run a command or snippet on many hosts and collect
  each host's exit code, stdout and stderr. Results can be saved as text or JSON.
- **Host health**: load, memory, disks, failed systemd units and top processes, read with a
  single SSH command. Nothing needs to be installed on the server.
- **Reachability** indicator in the tree, showing latency and server version.
- **External tools** (ping, traceroute, port test, FTP, browser, …) launched on a connection
  with host/port/user variables.

See [ROADMAP.md](ROADMAP.md) for what is done and what is planned (in Italian), and
[docs/confronto-mobaxterm.md](docs/confronto-mobaxterm.md) for a feature comparison with
MobaXterm.

## Requirements

| | Linux | Windows | macOS |
|---|---|---|---|
| OS | any recent distribution | Windows 10 1809+ / 11 (x64) | untested |
| Qt | 6.2+ (Core, Gui, Widgets, Network, Svg, LinguistTools) | 6.x MinGW (6.10.3 used) | 6.2+ |
| Terminal | `qtermwidget6` (LXQt 2.x) | `qtermwidget` with the ConPTY patch | `qtermwidget6` |
| Crypto | OpenSSL 3 (libcrypto) | OpenSSL 3 | OpenSSL 3 |
| Build | CMake 3.16+, C++17 compiler | CMake, Ninja, MinGW 13.1 | CMake, Xcode CLT |
| Runtime | `ssh` (OpenSSH client) | Windows' built-in OpenSSH client | `ssh` |

The app calls the OpenSSH client for every connection, so `ssh` must be installed and on the
`PATH`. File transfer needs the standard `sftp` subsystem on the server.

### QTermWidget patches

[`patches/qtermwidget`](patches/qtermwidget/README.md) contains five patches for
[lxqt/qtermwidget](https://github.com/lxqt/qtermwidget):

| Patch | Needed for | Without it |
|---|---|---|
| `0001` ConPTY backend | **Windows** (required) | does not build on Windows |
| `0002` `cursorLineText()` | automatic per-host command history | history is not recorded |
| `0003` exit code access | exit code in the session end bar | the reason is still read from the ssh output |
| `0004` `reportedWorkingUrl()` | Files panel following the terminal folder | the panel stays where you browse it |
| `0005` `setHighlightRules()` | keyword highlighting | no highlighting |

CMake detects whether `0002`–`0005` are present and disables only the matching features,
so a distribution's stock `qtermwidget6` package works on Linux.

## Building on Linux

### 1. Dependencies

Arch / Manjaro:

```bash
sudo pacman -S --needed base-devel cmake qt6-base qt6-svg qt6-tools qtermwidget openssh openssl
```

Fedora:

```bash
sudo dnf install gcc-c++ cmake qt6-qtbase-devel qt6-qtsvg-devel qt6-qttools-devel \
                 qtermwidget-devel openssl-devel openssh-clients
```

Debian / Ubuntu:

```bash
sudo apt install build-essential cmake qt6-base-dev qt6-svg-dev qt6-tools-dev \
                 qt6-tools-dev-tools qt6-l10n-tools libssl-dev openssh-client
```

The Qt 6 QTermWidget development package is only available on recent releases (LXQt 2.x,
for example Debian 13). Look it up with `apt search qtermwidget`. If only the Qt 5 version is
available, build QTermWidget from source (next step).

### 2. QTermWidget from source (optional)

Building QTermWidget from source is needed when your distribution has no Qt 6 package, or
when you want the features of patches `0002`–`0005`:

```bash
git clone https://github.com/lxqt/lxqt-build-tools.git
cmake -S lxqt-build-tools -B lxqt-build-tools/build -DCMAKE_INSTALL_PREFIX="$HOME/.local/sshm-deps"
cmake --build lxqt-build-tools/build && cmake --install lxqt-build-tools/build

git clone https://github.com/lxqt/qtermwidget.git
cd qtermwidget
git checkout bcd7594428e2d7368b1e957110457e0b610b01b5
git am /path/to/ssh-manager/patches/qtermwidget/*.patch
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INSTALL_PREFIX="$HOME/.local/sshm-deps" -DCMAKE_PREFIX_PATH="$HOME/.local/sshm-deps"
cmake --build build -j"$(nproc)" && cmake --install build
```

Then add `-DCMAKE_PREFIX_PATH="$HOME/.local/sshm-deps"` to the configure command below, and
make sure the library is found at run time, for example with
`export LD_LIBRARY_PATH="$HOME/.local/sshm-deps/lib:$LD_LIBRARY_PATH"`.

### 3. Build and run

```bash
git clone https://github.com/fpistonesi/ssh-manager.git
cd ssh-manager
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
./build/sshmanager
```

`sudo cmake --install build` installs the executable in `/usr/local/bin`.

## Building on Windows

Windows needs QTermWidget with the **ConPTY** backend (patch `0001`). The toolchain is the
MinGW build of Qt, installed with [aqtinstall](https://github.com/miurahr/aqtinstall)
(`pip install aqtinstall`).

The commands below assume that everything lives in one root folder, called `$R`, with this
layout:

```
$R\
├── 6.10.3\mingw_64\          Qt
├── Tools\                    MinGW, CMake, Ninja, OpenSSL (from aqt)
├── deps\prefix\              lxqt-build-tools + patched qtermwidget
├── qtermwidget\              qtermwidget sources (for the licence files)
└── ssh-manager\              this repository
```

### 1. Toolchain

```powershell
cd $R
aqt install-qt windows desktop 6.10.3 win64_mingw --outputdir .
aqt install-tool windows desktop tools_mingw1310 qt.tools.win64_mingw1310 --outputdir .
aqt install-tool windows desktop tools_cmake qt.tools.cmake --outputdir .
aqt install-tool windows desktop tools_ninja qt.tools.ninja --outputdir .
aqt install-tool windows desktop tools_opensslv3_x64 qt.tools.opensslv3.win_x64 --outputdir .

$env:PATH = "$R\Tools\mingw1310_64\bin;$R\Tools\CMake_64\bin;$R\Tools\Ninja;$R\6.10.3\mingw_64\bin;$env:PATH"
```

### 2. QTermWidget with the ConPTY patch

```powershell
git clone https://github.com/lxqt/lxqt-build-tools.git
cmake -S lxqt-build-tools -B lxqt-build-tools\build -G Ninja -DCMAKE_INSTALL_PREFIX="$R/deps/prefix" `
      -DCMAKE_PREFIX_PATH="$R/6.10.3/mingw_64"
cmake --build lxqt-build-tools\build; cmake --install lxqt-build-tools\build

git clone https://github.com/lxqt/qtermwidget.git
cd qtermwidget
git checkout bcd7594428e2d7368b1e957110457e0b610b01b5
git am ..\ssh-manager\patches\qtermwidget\*.patch
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$R/deps/prefix" `
      -DCMAKE_PREFIX_PATH="$R/6.10.3/mingw_64;$R/deps/prefix"
cmake --build build; cmake --install build
cd ..
```

### 3. Build and run

```powershell
cd ssh-manager
cmake -S . -B ..\build-sshmanager -G Ninja -DCMAKE_BUILD_TYPE=Release `
      -DCMAKE_PREFIX_PATH="$R/6.10.3/mingw_64;$R/deps/prefix" `
      -DOPENSSL_ROOT_DIR="$R/Tools/OpenSSLv3/Win_x64"
cmake --build ..\build-sshmanager
windeployqt --release --compiler-runtime ..\build-sshmanager\sshmanager.exe
..\build-sshmanager\sshmanager.exe
```

The build copies `libqtermwidget6.dll`, `libcrypto-3-x64.dll`, `kb-layouts` and
`color-schemes` next to the executable, and `windeployqt` adds Qt and the MinGW runtime. The
build folder then runs on its own. The executable carries the application icon and version
information.

### 4. Distributable package

```powershell
powershell -ExecutionPolicy Bypass -File packaging\windows\package.ps1
```

[`package.ps1`](packaging/windows/package.ps1) does the following:
1. builds a Release build in `$R\build-release`;
2. deploys Qt (English and Italian translations only) and adds the licence files;
3. checks that every required DLL is in the package and that the app starts with only
   `System32` on the `PATH`;
4. writes `$R\dist\SSHManager-<version>-win64.zip`, which needs no installation: unzip it and
   run `sshmanager.exe`. Add a `vault.db` next to the executable to make it fully portable; see
   [Portable mode](#portable-mode).

If [Inno Setup 6](https://jrsoftware.org/isinfo.php) is installed, the script also builds
`SSHManager-<version>-setup.exe` from [`sshmanager.iss`](packaging/windows/sshmanager.iss).
That installer is per user and needs no administrator rights. Uninstalling it keeps the vault
and the settings.

On the target PC, the only requirement is the Windows OpenSSH client, which is installed by
default on Windows 10 1809 and later (*Settings › Optional features › OpenSSH Client*).

## Building on macOS (untested)

macOS is not an officially supported platform yet and has not been tested. The code has no
Windows-only parts outside `#ifdef _WIN32`, and QTermWidget supports macOS, so a build
should work as follows:

```bash
brew install cmake ninja qt openssl@3
# lxqt-build-tools and qtermwidget from source, as in the Linux section,
# with -DCMAKE_PREFIX_PATH="$(brew --prefix qt);$HOME/.local/sshm-deps"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_PREFIX_PATH="$(brew --prefix qt);$HOME/.local/sshm-deps" \
      -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build
./build/sshmanager
```

Known limitations:
- the tunnel listening check reads `/proc/net/tcp`, which macOS lacks, so tunnel status relies
  only on the ssh output;
- the integrated title bar needs Qt 6.9 or later and has not been tried on a Mac. It puts the
  content under a transparent title bar, leaves 76 points for the traffic lights, moves the
  window from the empty parts of the tab row and zooms on double click (the system's "minimize
  on double click" preference is not followed). If it looks wrong, switch it off in
  *Settings › General*.

Reports and patches are welcome.

## Getting started

1. On first launch, create the master password. It cannot be recovered: without it the vault
   cannot be decrypted.
2. Create a folder (*New folder*), then a connection (`Ctrl+Shift+N`). Alternatively, import
   your existing hosts from *Vault › Import* (`~/.ssh/config`, PuTTY or an exported archive).
3. Double-click a connection (or press `Ctrl+Enter`) to open a session.
4. Press `Ctrl+K` at any time to search connections and actions, or to type `user@host:port`.

| Shortcut | Action |
|---|---|
| `Ctrl+K` or `Ctrl+Shift+K` | Command palette: every command, connection, snippet and local shell |
| `Ctrl+Shift+N` | New connection |
| `Ctrl+Enter` | Connect |
| `Ctrl+Shift+T` | Local terminal |
| `Ctrl+Shift+U` | File transfer window |
| `Ctrl+Shift+E` | Batch execution |
| `Ctrl+Shift+B` | Broadcast input |
| `Ctrl+Shift+S` | Toggle favourite |
| `Ctrl+Shift+W` (`Ctrl+W` outside the terminal) | Close the session (or the pane) |
| `Ctrl+PgUp` / `Ctrl+PgDown` | Previous / next session |
| `Ctrl+Shift+D` | Detach / reattach the session |
| `Alt+Shift+Right` / `Alt+Shift+Down` | Split side by side / below |
| `F11` | Full screen |
| `Ctrl+,` | Settings |
| `Ctrl+F1` | Collapse / expand the ribbon |
| `Ctrl+Shift+L` (`Ctrl+L` outside the terminal) | Lock the vault |
| `Ctrl+Shift+Q` (`Ctrl+Q` outside the terminal) | Quit |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` / `Ctrl+Shift+F` | Copy / paste / search in the terminal |
| `Delete` | Delete the selected connection (in the connection tree) |

In the terminal, `Ctrl` plus a letter goes to the shell (`Ctrl+W` deletes a word, `Ctrl+L`
clears the screen, `Ctrl+S`/`Ctrl+Q` are flow control); only `Ctrl+K` stays the palette. The
`Ctrl+Shift` variants above work everywhere, also in detached windows.

The interface language follows the system: Italian on Italian systems, English elsewhere. You
can change it from *Settings › General › Language*. The complete list of shortcuts is under
**?** › *Keyboard shortcuts* on the tab row.

## Where data is stored

| | Linux | Windows |
|---|---|---|
| Encrypted vault | `~/.config/sshmanager/vault.db` | `%LOCALAPPDATA%\sshmanager\vault.db` |
| Accepted host keys | `~/.config/sshmanager/known_hosts` | `%LOCALAPPDATA%\sshmanager\known_hosts` |
| Settings (no secrets) | `~/.config/sshmanager/sshmanager.conf` | registry, `HKCU\Software\sshmanager\sshmanager` |
| Session temp files | `~/.config/sshmanager/run/` (mode `0700`) | `%LOCALAPPDATA%\sshmanager\run\` |
| Vault backups (default, configurable) | `~/.config/sshmanager/backups/` | `%LOCALAPPDATA%\sshmanager\backups\` |
| Session logs (default, configurable) | `~/Documents/SSH Manager/logs/` | `Documents\SSH Manager\logs\` |

### Portable mode

If a `vault.db` file sits next to the executable, it takes priority over the standard
location. This works for the Windows zip on a USB stick, and for an extracted build on Linux.
In portable mode, these items live in the executable's folder:
- the vault and `known_hosts`;
- the settings, in `sshmanager\sshmanager.ini` (not in the registry).

The window title shows *(portable)*, and the status bar shows *Portable*; hover it to see
the folder in use.

- To use an existing vault, copy your `vault.db` next to `sshmanager.exe`.
- To start a new portable vault, create an **empty** file named `vault.db` there. The app then
  asks for a new master password.

Temporary session files (decrypted keys, askpass answers) are still written to the local
machine's `run/` folder and deleted when the session ends, so secrets never land on the
removable drive. The folder must be writable.

## Security notes

- OpenSSH needs key files and askpass answers on disk. While a session runs, they are written
  to `run/`, readable only by the user (`0600` on Linux, the user profile ACL on Windows), and
  deleted when the session closes. Leftovers from a crash are removed at the next start.
- While the vault is unlocked, decrypted data is necessarily in process memory. Wiping on lock
  is best effort: Qt widgets may keep transient copies of strings.
- New host keys must be confirmed, and a changed host key blocks the connection with a clear
  warning.
- Exported archives are encrypted with their own password. Credentials (including TOTP
  secrets) are excluded unless you choose to include them.
- Session logs are plain text, readable only by the user (`0600` on Linux). Typed passwords
  do not appear because the terminal does not echo them, but anything printed on screen does.
  In portable mode they go to `logs\` next to the executable.

## Tests

When Qt Test is available, the build also produces two test programs:
- `test_core`, without a GUI:
  - TOTP against the RFC 6238 vectors, and the askpass helper run the way OpenSSH runs it;
  - the session log filter, vault backups and rotation, the SSH command lines, tmux and
    "follow the folder" setup;
  - the reopen-at-startup record, the monitoring bar parser, highlighting rules;
  - key parsing for the credential audit, against keys made by the real `ssh-keygen`;
- `test_session`, through real terminals running local shells:
  - session logging and "Save output";
  - detach and reattach, split panes;
  - which shortcut reaches the shell and which the app;
  - palette entries, keyword highlighting as drawn, the credential audit dialog.

  On Windows it is a GUI program: pass `-o result.txt,txt` to get the report.

```bash
cmake --build build && ctest --test-dir build --output-on-failure
```

Both programs have optional checks against a disposable `sshd` on `127.0.0.1` (for example a
Docker container). Set `SSHM_E2E_PORT`, `SSHM_E2E_USER` and `SSHM_E2E_PASSWORD` to enable them:
- `test_core` checks the SSH options (the server needs `X11Forwarding yes` and
  `AcceptEnv SSHM_MARK`);
- `test_session` checks the Files panel and the monitoring bar.

More variables add more server checks in `test_session`:
- `SSHM_E2E_TMUX`: tmux;
- `SSHM_E2E_FOLLOW`: "follow the terminal folder" (the user's shell must be bash);
- `SSHM_E2E_DROP`: the network drop. Set it to a command that takes the server away, for
  example `wsl -e docker pause <container>`.

On Windows, run the tests with Qt's `bin` folder on the `PATH`. Configure with
`-DSSHMANAGER_BUILD_TESTS=OFF` to skip them.

## Contributing

Issues and pull requests are welcome. User-visible strings are translated in
`translations/sshmanager_{en,it}.ts` and compiled into the executable at build time.

## License

SSH Manager is free software, released under the **GNU General Public License v3.0**. See
[LICENSE](LICENSE).

Third-party components:
- [Qt](https://www.qt.io/), LGPL v3, dynamically linked;
- [QTermWidget](https://github.com/lxqt/qtermwidget), GPL v2 or later, with BSD-3-Clause and LGPL parts;
- [OpenSSL](https://www.openssl.org/), Apache License 2.0;
- the Windows package also ships the MinGW-w64/GCC runtime (GPL with the runtime exception).
