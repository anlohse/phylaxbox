# Third-party notices

PhylaxBox is licensed under the GNU General Public License, version 3 or later (see
`LICENSE`). It includes or links the following components, whose licenses are
compatible with it.

## Compiled into the programs

| Component | License | Where |
|-----------|---------|-------|
| [libsodium](https://libsodium.org/) | ISC | cryptography (all programs) |
| [zlib](https://zlib.net/) | zlib | vault compression |
| [nlohmann/json](https://github.com/nlohmann/json) | MIT | JSON |
| [cpp-httplib](https://github.com/yhirose/cpp-httplib) | MIT | HTTPS client, OAuth loopback listener (desktop app) |
| [OpenSSL 3](https://www.openssl.org/) | Apache License 2.0 | TLS (desktop app). Statically linked on Windows; the system library on Linux |
| [webview](https://github.com/webview/webview) | MIT | desktop window and page |
| Microsoft WebView2 SDK headers | Microsoft WebView2 SDK license (BSD-style) | Windows build only; the WebView2 runtime is part of Windows |

## Data files

| Data | License | Use |
|------|---------|-----|
| [EFF Long Wordlist](https://www.eff.org/dice) | CC BY 3.0 US, © Electronic Frontier Foundation | passphrase generator (`core/crypto/data`) |
| [Public Suffix List](https://publicsuffix.org/) | Mozilla Public License 2.0 | matching logins to sites (`core/web/data`, unmodified) |

## System libraries used on Linux (not shipped)

GTK 3 and WebKitGTK 4.1 (LGPL), GLib (LGPL), libsecret (LGPL), OpenSSL 3 (Apache
License 2.0), glibc and libstdc++ (GPL with runtime exceptions), installed by the
distribution's package manager.

## Used only to build or test (not shipped)

GoogleTest (BSD-3-Clause), vcpkg (MIT), CMake (BSD-3-Clause), and libsodium.js
(`libsodium-wrappers-sumo`, ISC) used by `tools/vault-reference`.

The full license texts are available at the linked project pages; the MPL 2.0 text of the
Public Suffix List is at <https://mozilla.org/MPL/2.0/>.
