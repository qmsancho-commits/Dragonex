# Dragonex

Dragonex is a Windows desktop browser prototype built on PySide6 and Qt WebEngine. It loads real websites through the embedded Chromium engine and provides local history, bookmarks, downloads, request filtering and a cautious download-scan workflow.

## Requirements

- Windows 10/11 x64
- Python 3.11 (64-bit)
- Internet access for package installation and browsing
- Optional: ClamAV `clamscan` installed and available on PATH

## Run from source

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

## Build

Run `build\build_windows.bat` from Windows. The script creates `dist\Dragonex\Dragonex.exe` plus its supporting files. This is an onedir build, not a standalone single-file executable. Zip the complete `dist\Dragonex` directory for distribution.

## Security model and limitations

- URL risk scores are transparent heuristics, not a reputation service and not proof of maliciousness or safety.
- HTTPS only encrypts transport; it does not certify that a site is trustworthy.
- Request filtering uses a small bundled domain list. It is not a full EasyList/EasyPrivacy implementation, and no remote list updater is enabled by default.
- SHA-256 scanning checks only hashes explicitly added to `config/security.json`. ClamAV is used only when `clamscan` is installed. If neither source can verify a file, Dragonex reports `UNVERIFIED`.
- A clean ClamAV result means no detection by the installed signatures, not a guarantee of safety.
- Downloads are never automatically executed. Detected files are moved into `%LOCALAPPDATA%\Dragonex\Quarantine`.
- Browser engine security depends on the Qt WebEngine/Chromium version supplied by the installed PySide6 package. Keep it updated.
- This initial release does not implement cloud reputation, phishing feed synchronization, sandbox execution, extension support, password management, sync, or installer signing.

## Data locations

- Database and browser profile: `%LOCALAPPDATA%\\Dragonex`
- Settings: `%LOCALAPPDATA%\\Dragonex\\settings.json`
- Default downloads: `%USERPROFILE%\\Downloads\\Dragonex`

## Tests

Run `python -m unittest discover -s tests -v`. Tests cover deterministic URL heuristic and hash behavior only; they do not substitute for end-to-end Windows browser/security testing.

## Project structure

- `browser/`: Qt browser window, tabs, navigation and downloads
- `security/`: URL assessment, filtering, hashing and quarantine
- `database/`: SQLite persistence
- `config/`: bundled preferences and domain/hash lists
- `tests/`: unit tests
- `build/`: Windows build script
