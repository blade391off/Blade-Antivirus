<img width="256" height="140" alt="image" src="https://github.com/user-attachments/assets/fccee541-3023-4d7a-951d-3798d2824fe8" />

# BladeAntivirus

*This project is not supported within the territory of the Russian Federation. If you are from Russia, consider what your state is doing to our cities.*

Open-source antivirus for Windows written in C++20 and Qt 6.

BladeAntivirus scans files using SHA-256 signature matching, YARA rules, and PE heuristics. It also includes real-time folder monitoring, quarantine, exclusions/whitelist controls, and signed hash-database updates.

The source code is available under the GPL-3.0 license.

## Features

- **Signature scanning** — SHA-256 hash matching against a local threat database. The bundled offline database (`database/hashes.txt`) contains 279,831 hashes and includes the EICAR test hash (`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`).
- **YARA rules** — 71 YARA rule files (114 rule declarations) loaded from the `yara/` directory.
- **PE analysis** — static checks for suspicious imports, section entropy/packing indicators, and structural anomalies.
- **Real-time monitoring** — watches user folders with `ReadDirectoryChangesW` and scans files after they are written to disk. Real-time protection state is persisted and restored after restart. This is post-write monitoring, not a kernel or pre-execution filter.
- **Quarantine** — malicious detections can be quarantined automatically (enabled by default). Quarantining suspicious detections is optional. Quarantine payloads are encrypted with Windows DPAPI and stored with a manifest; restore verifies SHA-256.
- **Whitelist and exclusions** — exclusions and whitelist entries can be managed in Settings (by path or SHA-256 hash).
- **Signed database updates** — updates download `hashes.txt` and its detached `hashes.txt.sig` over HTTPS and verify the RSA-2048/SHA-256 signature before replacing the local database. If verification fails, the previous database is kept.
- **Self-protection** — while running, BladeAntivirus hardens its process and executable DACLs to block tampering/termination by unprivileged processes. Original ACLs are restored on clean exit.
- **Windows integration** — system tray, optional start with Windows (HKCU Run key), scan history, and quarantine management.

## Download

Prebuilt binaries are published on the [Releases page](https://github.com/blade391off/Blade-Antivirus/releases).

## Installation

1. Download the release package from [Releases](https://github.com/blade391off/Blade-Antivirus/releases).
2. Run `BladeAntivirus-Installer.exe` (requests administrator rights) or extract the ZIP.
3. Keep the `database` and `yara` folders next to `BladeAntivirus.exe`.

The installer removes the previous installation files but preserves local app data (database/quarantine/settings stored under `%LOCALAPPDATA%\BladeAntivirus\BladeAntivirus`).

## Building from source

Requirements:

- Qt 6.8+ (Core, Gui, Qml, Quick, QuickControls2, Widgets, Network, Sql)
- CMake 3.25+
- MinGW-w64 with C++20 support
- YARA 4.5 static library
- Static OpenSSL `libcrypto`

```bash
cmake -S . -B build -G "MinGW Makefiles" ^
  -DCMAKE_PREFIX_PATH="D:/Qt/6.12.0/mingw_64" ^
  -DYARA_ROOT="D:/yara/install" ^
  -DOPENSSL_CRYPTO="D:/yara/installed/x64-mingw-dynamic-static/lib/libcrypto.a"

cmake --build build -j
```

Preset (reference toolchain):

```bash
cmake --preset mingw-msys2
cmake --build --preset default
```

After build, the `database` and `yara` folders are copied next to the executable.

## Database updates

The updater expects a signed database:

- `hashes.txt` — SHA-256 hashes (one per line)
- `hashes.txt.sig` — detached RSA-2048 PKCS#1 v1.5 / SHA-256 signature

Default update source:

```text
https://github.com/blade391off/Blade-Antivirus/releases/download/database-latest/hashes.txt
```

`database-latest` is a separate release tag intended for signed database assets. Until it is published, the app keeps the bundled/local database.

Maintainer scripts:

- `tools/Build-SignedDatabase.ps1` — builds/deduplicates `database/hashes.txt`, signs it with `blade_sign.pfx`, and writes `database/hashes.txt.sig`. Use `-Publish` only when intentionally publishing the signed database release.
- `tools/Build-Installer.ps1` — compiles the installer with an embedded manifest (`requireAdministrator`) and embedded ZIP.

## Technical notes

- A hash-database hit is reported as malicious. YARA/heuristic detections can be reported as suspicious depending on the scan result.
- Real-time protection scans files after write events; it does not block process creation or file execution at kernel level.
- The local quarantine store is under `%LOCALAPPDATA%\BladeAntivirus\BladeAntivirus\quarantine`.
- The EICAR test file is a standard antivirus test string (not real malware): <https://www.eicar.org/download-anti-malware-testfile/>.

## Contributing

Bug reports and pull requests are welcome.

- Keep changes focused and consistent with the existing codebase.
- Include reproduction steps for bugs.
- Do not submit real malware samples or secrets.

Use the [issue tracker](https://github.com/blade391off/Blade-Antivirus/issues) for bug reports and feature requests.

## License

BladeAntivirus is distributed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE).
