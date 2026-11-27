#include "credential_store.h"

#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <wincred.h>
#else
#include <libsecret/secret.h>
#endif

namespace pb::app::credentials {

#ifdef _WIN32

namespace {

std::wstring target(const std::string& key) {
    const std::string full = "PhylaxBox:" + key;
    const int n = MultiByteToWideChar(CP_UTF8, 0, full.c_str(), static_cast<int>(full.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, full.c_str(), static_cast<int>(full.size()), out.data(), n);
    return out;
}

} // namespace

bool store(const std::string& key, const std::string& secret) {
    std::wstring name = target(key);
    std::vector<BYTE> blob(secret.begin(), secret.end());
    CREDENTIALW cred{};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = name.data();
    cred.CredentialBlobSize = static_cast<DWORD>(blob.size());
    cred.CredentialBlob = blob.data();
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE; // this computer, not roaming profiles
    wchar_t user[] = L"PhylaxBox";
    cred.UserName = user;
    const bool ok = CredWriteW(&cred, 0) != FALSE;
    SecureZeroMemory(blob.data(), blob.size());
    return ok;
}

std::optional<std::string> load(const std::string& key) {
    const std::wstring name = target(key);
    PCREDENTIALW cred = nullptr;
    if (!CredReadW(name.c_str(), CRED_TYPE_GENERIC, 0, &cred)) return std::nullopt;
    std::string secret(reinterpret_cast<const char*>(cred->CredentialBlob), cred->CredentialBlobSize);
    CredFree(cred);
    return secret;
}

void erase(const std::string& key) {
    const std::wstring name = target(key);
    CredDeleteW(name.c_str(), CRED_TYPE_GENERIC, 0);
}

#else

namespace {

const SecretSchema* schema() {
    static const SecretSchema s = [] {
        SecretSchema schema{}; // reserved fields zero
        schema.name = "org.phylaxbox.Secret";
        schema.flags = SECRET_SCHEMA_NONE;
        schema.attributes[0] = {"key", SECRET_SCHEMA_ATTRIBUTE_STRING};
        return schema;
    }();
    return &s;
}

} // namespace

bool store(const std::string& key, const std::string& secret) {
    GError* error = nullptr;
    const std::string label = "PhylaxBox (" + key + ")";
    const gboolean ok = secret_password_store_sync(schema(), SECRET_COLLECTION_DEFAULT, label.c_str(),
                                                   secret.c_str(), nullptr, &error, "key", key.c_str(), nullptr);
    if (error) g_error_free(error);
    return ok != FALSE;
}

std::optional<std::string> load(const std::string& key) {
    GError* error = nullptr;
    gchar* secret = secret_password_lookup_sync(schema(), nullptr, &error, "key", key.c_str(), nullptr);
    if (error) g_error_free(error);
    if (!secret) return std::nullopt;
    std::string out(secret);
    secret_password_free(secret); // wipes it
    return out;
}

void erase(const std::string& key) {
    GError* error = nullptr;
    secret_password_clear_sync(schema(), nullptr, &error, "key", key.c_str(), nullptr);
    if (error) g_error_free(error);
}

#endif

} // namespace pb::app::credentials
