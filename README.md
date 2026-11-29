# PhylaxBox

Privacy-first password manager without a central server: the vault is an encrypted file the
user keeps locally or syncs through their own cloud account.
Product and technical specification: [docs/architecture/specification.md](docs/architecture/specification.md).
Progress and what is left: [ROADMAP.md](ROADMAP.md).

## Repository layout

| Path                  | Component | Status |
|-----------------------|-----------|--------|
| `core/crypto/`        | libsodium wrappers: Argon2id, XChaCha20-Poly1305, secure memory | implemented |
| `core/vault/`         | Container v1 ([format](docs/vault-format/README.md)): password + recovery key slots, anti-rollback revision, compression | implemented |
| `core/storage/`       | Local vault file (create, unlock, recovery, verified saves, versioned backups and restore), atomic file I/O, local configuration | implemented |
| `core/sync/`          | Cloud storage over an abstract HTTP transport: Dropbox (PKCE OAuth, revision-checked uploads), Google Drive (PKCE OAuth, `drive.file`, revision verification); three-way merge; sync engine (rollback checks, key slot changes) | implemented |
| `core/models/`        | Vault content schema 1 (entries, tombstones, sync conflicts), shared types, errors | implemented |
| `core/web/`           | Site matching for the browser: URL parsing, punycode, registrable domains from the Public Suffix List, look-alike domain heuristics | implemented |
| `ipc/`                | Local channel between the native host and the app: named pipe / Unix socket, current user only | implemented |
| `desktop/src/`        | Desktop app: webview UI, async JS bridge to the vault, native clipboard and file dialogs, OS session lock watcher, browser service (pairing, authentication, extension requests), sync service (Dropbox / Google Drive connection, scheduling), OS credential store, TLS transport, OAuth loopback listener | vault + credential management, settings, backups, browser integration, cloud sync |
| `desktop/frontend/`   | `app.html` (embedded in the binary, with a hash-based CSP): create/unlock/recover, vault location, credential list, search, details, editor, password and passphrase generator, settings, backups, connected browsers, pairing dialog, auto-lock; Portuguese (Brazil) and English | implemented |
| `native-host/`        | Browser Native Messaging host (spec §9): validates and relays messages to the app; browser manifests | implemented |
| `browser-extension/`  | Manifest V3 extension for Chrome/Edge and Firefox: pairing, unlock, logins for the current site, search, fill, save and update logins (optional automatic detection), look-alike site warnings, generator, Ctrl+Shift+L; Portuguese (Brazil) and English ([protocol](docs/browser-integration/protocol.md)) | implemented |
| `packaging/`          | CPack installers (Windows NSIS/ZIP, Linux DEB/TGZ) | implemented |
| `tests/`              | `crypto/` vectors and container, `unit/`, `integration/` (real local sockets) | |
| `docs/`               | `architecture/` spec and ADRs, `vault-format/` format + test vectors | |
| `tools/vault-reference/` | Independent JS implementation of the format, checks the test vectors | |

Planned, not started: `android/`, `docs/security/`, macOS packaging.

The passphrase generator uses the [EFF Long Wordlist](https://www.eff.org/dice)
(© Electronic Frontier Foundation, CC BY 3.0 US); see `core/crypto/data/README.md`.
Site matching uses the [Public Suffix List](https://publicsuffix.org/) (MPL 2.0); see
`core/web/data/README.md`.

## Prerequisites

* Windows: Visual Studio 2022 (MSVC v143) and CMake ≥ 3.25
* Linux: GCC ≥ 11, CMake ≥ 3.25, Ninja, `pkg-config autoconf autoconf-archive automake libtool`,
  and for the desktop app `libgtk-3-dev libwebkit2gtk-4.1-dev libsecret-1-dev libssl-dev`
  (OpenSSL comes from the system on Linux, so it gets the distribution's security updates).
  Packages are built on Ubuntu 22.04 and run on Ubuntu 22.04+ and Debian 12+.
* [vcpkg](https://github.com/microsoft/vcpkg) cloned somewhere, with `VCPKG_ROOT` pointing to it.
  Dependencies are declared in [`vcpkg.json`](vcpkg.json) (manifest mode) and pinned by `builtin-baseline`;
  they are built automatically on the first configure.

## Build and test

```sh
cmake --preset windows             # core + desktop + native host + tests
cmake --build --preset windows-release
ctest --preset windows
```

Windows with Ninja (what CI uses; run from an MSVC v143 developer prompt, e.g.
`vcvarsall.bat x64 -vcvars_ver=14.44`): presets `windows-ninja` and `windows-ninja-core`.

Linux: `cmake --preset linux`, `cmake --build --preset linux`, `ctest --preset linux`.

Core only (no OpenSSL / webview), any OS with Ninja:

```sh
cmake --preset core
cmake --build --preset core
ctest --preset core
```

The vcpkg triplet `x64-windows-static-v143` (in `triplets/`) pins the v143 toolset so the
dependencies and the project are compiled by the same MSVC even when a newer Visual Studio
is also installed.

## Continuous integration and releases

* **Every branch push and pull request** ([ci.yml](.github/workflows/ci.yml)) builds everything
  on Linux (Ubuntu 22.04) and Windows and runs all the tests, including the end-to-end test of
  the real page in the real webview (WebKitGTK under Xvfb, WebView2), clang-tidy
  ([`.clang-tidy`](.clang-tidy), `tools/clang-tidy.sh build/linux`), the vault test vectors
  with the independent JS implementation, and the browser extension's tests and packages.
  Dependabot proposes updates of the Actions and npm packages weekly.
* **Pushing a tag `vMAJOR.MINOR.PATCH[-suffix]`** ([release.yml](.github/workflows/release.yml))
  runs the tests, then builds and attaches to a GitHub release:
  * `PhylaxBox-<version>-windows-x64.exe` (NSIS installer) and `.zip` (portable)
  * `phylaxbox_<version>_amd64.deb` (inside, pre-releases use `~`, e.g. `1.1.0~beta.1`, so apt orders them first) and `phylaxbox-<version>-linux-x86_64.tar.gz`
  * `phylaxbox-extension-chrome-<version>.zip` and `phylaxbox-extension-firefox-<version>.zip`
  * `SHA256SUMS.txt`

  The version comes from the tag (`v1.0.0` → `1.0.0`); a suffix (`v1.1.0-beta.1`) marks the
  release as a pre-release. Example:

  ```sh
  git tag v0.1.0
  git push origin v0.1.0
  ```

* The Dropbox app key is read from the repository variable `DROPBOX_APP_KEY`
  (Settings → Secrets and variables → Actions → Variables); builds without it have Dropbox disabled.

Locally: `cpack --config build/windows/CPackConfig.cmake -C Release` (needs NSIS) or
`cpack --config build/linux/CPackConfig.cmake`; `node browser-extension/build.mjs --version 1.0.0 --zip`.

## Browser extension (development)

The installers register the native messaging host for Chrome, Edge, Chromium and Firefox
(Windows: `HKLM\Software\...\NativeMessagingHosts`; Linux: `/etc/opt/chrome`, `/etc/chromium`,
`/etc/opt/edge`, `/usr/lib/mozilla`). To try a local build instead:

```sh
node browser-extension/build.mjs                    # dist/chrome and dist/firefox
node browser-extension/dev/register-native-host.mjs build/windows/bin/Release/phylaxbox-native-host.exe
```

Then load `browser-extension/dist/chrome` as an unpacked extension (`chrome://extensions`,
developer mode) or `dist/firefox/manifest.json` as a temporary add-on (`about:debugging`),
start the app from `build/windows/bin/Release/` and click the PhylaxBox button: the app asks
you to approve the browser once. `--remove` undoes the registration. The extension's own
tests: `cd browser-extension && node --test`.

## Dropbox

Settings → Synchronization connects the vault (or, on a new computer, the first-run screen's
"I already have a vault in Dropbox"). Linking uses OAuth 2 authorization code + PKCE (public
client — no app secret in the binary), with a one-shot listener on `127.0.0.1:8881`. The
refresh token goes to the OS credential store; access tokens live only in memory. Saves are
conditional on the last known revision (`rev`), and changes from several computers are merged
three-way ([ADR 0004](docs/architecture/adr/0004-cloud-sync.md)).

To enable it in a build:

1. Create an app at <https://www.dropbox.com/developers/apps> with **Scoped access** and **App folder**.
2. Permissions: `files.content.read`, `files.content.write`, `account_info.read` (to show the connected account).
3. OAuth 2 → Redirect URIs: `http://127.0.0.1:8881/phylaxbox/callback`. Allow public clients (PKCE).
4. Configure with the app key: `cmake --preset windows -DPB_DROPBOX_APP_KEY=<app key>`.

Apps start in development status (limited number of linked users); request production
status in the Dropbox console before publishing.

## Google Drive

The vault goes to a visible `PhylaxBox` folder in the user's Drive, with the `drive.file` scope only
([ADR 0005](docs/architecture/adr/0005-google-drive.md)). To enable it in a build:

1. In the Google Cloud console, create a project and enable the **Google Drive API**.
2. OAuth consent screen: add the scope `.../auth/drive.file`; while in "Testing", add the
   accounts that may connect (their refresh tokens expire after 7 days until the app is
   published).
3. Credentials → OAuth client ID → **Desktop app**. No redirect URI is needed: the app
   listens on a free loopback port.
4. Configure: `cmake --preset windows -DPB_GOOGLE_CLIENT_ID=<id> -DPB_GOOGLE_CLIENT_SECRET=<secret>`.
   Google requires the secret for desktop clients and does not treat it as confidential;
   CI reads it from the `GOOGLE_CLIENT_SECRET` repository secret and the id from the
   `GOOGLE_CLIENT_ID` variable.

## Test vectors

`docs/vault-format/test-vectors/vault-v1.json` is checked by the C++ tests and by an independent JS
implementation in `tools/vault-reference` (`npm install && npm test`).
To regenerate after a deliberate format change:

```sh
build/windows/tests/Release/phylaxbox_core_tests --gtest_also_run_disabled_tests --gtest_filter=*GenerateVectors*
```

## License

PhylaxBox is free software, licensed under the [GNU General Public License v3.0 or later](LICENSE).
Third-party components and their licenses: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
