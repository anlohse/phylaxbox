#ifndef PB_GOOGLE_DRIVE_H_
#define PB_GOOGLE_DRIVE_H_

#include "sync/cloud_storage.h"
#include "sync/dropbox_oauth.h" // pkce_pair, random_state, url_encode, tokens
#include "sync/http_transport.h"

#include <chrono>
#include <functional>
#include <string>
#include <vector>

// Google Drive (spec §6.4, ADR 0005): the vault in a visible "PhylaxBox"
// folder, with the drive.file scope (the app sees only the files it
// created). OAuth 2 for installed apps: PKCE, a loopback redirect, and the
// client secret Google requires even though it is not confidential.
namespace pb::sync::google {

constexpr const char* AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth";
constexpr const char* TOKEN_BASE = "https://oauth2.googleapis.com";
constexpr const char* API_BASE = "https://www.googleapis.com";
constexpr const char* SCOPE = "https://www.googleapis.com/auth/drive.file";

std::string build_authorize_url(const std::string& client_id, const std::string& redirect_uri,
                                const dropbox::pkce_pair& pkce, const std::string& state);

// Throws authentication_exception when Google refuses the code.
dropbox::tokens exchange_code(http_transport& http, const std::string& client_id,
                              const std::string& client_secret, const std::string& code,
                              const std::string& code_verifier, const std::string& redirect_uri);

// Throws authentication_exception(NOT_LINKED) when the refresh token was
// revoked or expired: the user must connect again.
dropbox::tokens refresh_access_token(http_transport& http, const std::string& client_id,
                                     const std::string& client_secret, const std::string& refresh_token);

class drive_storage : public cloud_storage {
public:
    using clock_fn = std::function<std::chrono::steady_clock::time_point()>;
    static constexpr const char* FOLDER_NAME = "PhylaxBox";
    static constexpr const char* FILE_NAME = "vault.phylaxbox";

    drive_storage(http_transport& http, std::string client_id, std::string client_secret,
                  std::string refresh_token, clock_fn now = &std::chrono::steady_clock::now);

    // rev = the Drive head revision id of the file.
    std::optional<remote_file> download() override;
    // Drive has no conditional upload: the head revision is checked before
    // uploading, and the revision history after. If another device uploaded
    // in between, its version is put back on top and sync_conflict_exception
    // is thrown, so the caller merges again and nothing is lost.
    std::string upload(byte_view data, const std::string& base_rev) override;
    void remove() override;
    std::string account_name() override;
    void revoke() override;

private:
    struct file_info {
        std::string id;
        std::string head;
    };
    http_response send(http_request req);
    void refresh();
    std::optional<file_info> find_file();      // the oldest one, if a race made two
    std::vector<file_info> find_files();
    std::string folder_id();                   // created when missing
    std::string head_revision(const std::string& file_id);
    std::vector<std::string> revisions(const std::string& file_id); // oldest first
    std::string read_revision(const std::string& file_id, const std::string& revision);
    std::string put_content(const std::string& file_id, byte_view data); // returns the new head

    http_transport& m_http;
    std::string m_client_id;
    std::string m_client_secret;
    std::string m_refresh_token;
    clock_fn m_now;
    std::string m_access_token;
    std::chrono::steady_clock::time_point m_expires_at{};
};

} // namespace pb::sync::google

#endif // PB_GOOGLE_DRIVE_H_
