#ifndef PB_CREDENTIAL_STORE_H_
#define PB_CREDENTIAL_STORE_H_

#include <optional>
#include <string>

// Secrets kept by the operating system for this user (spec §6.3): cloud
// refresh tokens. Never the master password or vault keys.
//   Windows: Credential Manager (generic credentials, this computer only).
//   Linux:   the Secret Service (GNOME Keyring, KWallet...) through libsecret.
namespace pb::app::credentials {

// `key` names the secret ("dropbox:<vault id>"). False when there is no
// credential store (e.g. a Linux session without a Secret Service).
bool store(const std::string& key, const std::string& secret);
std::optional<std::string> load(const std::string& key);
void erase(const std::string& key);

} // namespace pb::app::credentials

#endif // PB_CREDENTIAL_STORE_H_
