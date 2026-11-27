#include "sync/google_drive.h"

#include "crypto/crypto.h"
#include "models/pbexceptions.h"

#include <nlohmann/json.hpp>
#include <sodium.h>

#include <algorithm>
#include <optional>

namespace pb::sync::google {

namespace {

constexpr std::chrono::seconds EXPIRY_MARGIN{60};
constexpr const char* FOLDER_MIME = "application/vnd.google-apps.folder";

std::string form_encode(const std::vector<std::pair<std::string, std::string>>& fields) {
    std::string body;
    for (const auto& [k, v] : fields) {
        if (!body.empty()) body += '&';
        body += k + "=" + dropbox::url_encode(v);
    }
    return body;
}

std::string error_of(const http_response& res) {
    try {
        const auto js = nlohmann::json::parse(res.body);
        if (js.contains("error") && js["error"].is_string()) return js["error"].get<std::string>();
        if (js.contains("error") && js["error"].is_object()) return js["error"].value("message", std::string());
    } catch (const nlohmann::json::exception&) {
    }
    return res.body.substr(0, 200);
}

[[noreturn]] void fail(const http_response& res) { throwHttpException(res.status, error_of(res)); }

dropbox::tokens token_request(http_transport& http, std::string body, bool is_refresh) {
    http_request req;
    req.base_url = TOKEN_BASE;
    req.path = "/token";
    req.body = std::move(body);
    req.content_type = "application/x-www-form-urlencoded";
    const http_response res = http.post(req);
    if (res.status == 200) {
        try {
            const auto js = nlohmann::json::parse(res.body);
            dropbox::tokens t;
            t.access_token = js.at("access_token").get<std::string>();
            t.refresh_token = js.value("refresh_token", std::string());
            t.expires_in = std::chrono::seconds(js.value("expires_in", 3600));
            return t;
        } catch (const nlohmann::json::exception& e) {
            throw http_exception(ErrorCodes::OTHER_4XX_ERROR, std::string("bad token response: ") + e.what());
        }
    }
    const std::string error = error_of(res);
    if (res.status == 400 || res.status == 401) {
        // invalid_grant: revoked, expired (7 days for apps in "testing"), or a bad code.
        throw authentication_exception(is_refresh ? ErrorCodes::NOT_LINKED : ErrorCodes::UNAUTHORIZED,
                                       "Google refused the token request: " + error);
    }
    fail(res);
}

std::string random_boundary() {
    unsigned char raw[12];
    crypto::random_bytes(raw, sizeof(raw));
    char hex[sizeof(raw) * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), raw, sizeof(raw));
    return std::string("phylaxbox-") + hex;
}

} // namespace

std::string build_authorize_url(const std::string& client_id, const std::string& redirect_uri,
                                const dropbox::pkce_pair& pkce, const std::string& state) {
    return std::string(AUTHORIZE_URL) + "?" +
           form_encode({{"client_id", client_id},
                        {"redirect_uri", redirect_uri},
                        {"response_type", "code"},
                        {"scope", SCOPE},
                        {"code_challenge", pkce.challenge},
                        {"code_challenge_method", "S256"},
                        {"state", state},
                        {"access_type", "offline"}, // a refresh token
                        {"prompt", "consent"}});    // ...every time, even when re-connecting
}

dropbox::tokens exchange_code(http_transport& http, const std::string& client_id, const std::string& client_secret,
                              const std::string& code, const std::string& code_verifier,
                              const std::string& redirect_uri) {
    return token_request(http,
                         form_encode({{"grant_type", "authorization_code"},
                                      {"code", code},
                                      {"client_id", client_id},
                                      {"client_secret", client_secret},
                                      {"code_verifier", code_verifier},
                                      {"redirect_uri", redirect_uri}}),
                         false);
}

dropbox::tokens refresh_access_token(http_transport& http, const std::string& client_id,
                                     const std::string& client_secret, const std::string& refresh_token) {
    return token_request(http,
                         form_encode({{"grant_type", "refresh_token"},
                                      {"refresh_token", refresh_token},
                                      {"client_id", client_id},
                                      {"client_secret", client_secret}}),
                         true);
}

// --- drive_storage ------------------------------------------------------------------

drive_storage::drive_storage(http_transport& http, std::string client_id, std::string client_secret,
                             std::string refresh_token, clock_fn now)
    : m_http(http), m_client_id(std::move(client_id)), m_client_secret(std::move(client_secret)),
      m_refresh_token(std::move(refresh_token)), m_now(std::move(now)) {}

void drive_storage::refresh() {
    const auto t = refresh_access_token(m_http, m_client_id, m_client_secret, m_refresh_token);
    m_access_token = t.access_token;
    m_expires_at = m_now() + t.expires_in - EXPIRY_MARGIN;
}

http_response drive_storage::send(http_request req) {
    if (m_access_token.empty() || m_now() >= m_expires_at) refresh();
    req.base_url = API_BASE;
    const auto auth_index = req.headers.size();
    req.headers.emplace_back("Authorization", "Bearer " + m_access_token);
    http_response res = m_http.post(req);
    if (res.status == 401) {
        refresh();
        req.headers[auth_index].second = "Bearer " + m_access_token;
        res = m_http.post(req);
    }
    if (res.status == 401) throw authentication_exception(ErrorCodes::NOT_LINKED, "Google refused the access token");
    return res;
}

std::vector<drive_storage::file_info> drive_storage::find_files() {
    http_request req;
    req.method = "GET";
    const std::string q = std::string("name='") + FILE_NAME + "' and trashed=false";
    req.path = "/drive/v3/files?spaces=drive&orderBy=createdTime&fields=files(id,headRevisionId)&q=" +
               dropbox::url_encode(q);
    const http_response res = send(std::move(req));
    if (res.status != 200) fail(res);
    std::vector<file_info> out;
    for (const auto& f : nlohmann::json::parse(res.body).value("files", nlohmann::json::array())) {
        out.push_back({f.value("id", std::string()), f.value("headRevisionId", std::string())});
    }
    return out;
}

std::optional<drive_storage::file_info> drive_storage::find_file() {
    auto files = find_files();
    if (files.empty()) return std::nullopt;
    return files.front(); // oldest: a creation race keeps the first one
}

std::string drive_storage::folder_id() {
    http_request req;
    req.method = "GET";
    const std::string q = std::string("name='") + FOLDER_NAME + "' and mimeType='" + FOLDER_MIME + "' and trashed=false";
    req.path = "/drive/v3/files?spaces=drive&orderBy=createdTime&fields=files(id)&q=" + dropbox::url_encode(q);
    http_response res = send(std::move(req));
    if (res.status != 200) fail(res);
    const auto files = nlohmann::json::parse(res.body).value("files", nlohmann::json::array());
    if (!files.empty()) return files.front().value("id", std::string());

    http_request create;
    create.path = "/drive/v3/files?fields=id";
    create.body = nlohmann::json{{"name", FOLDER_NAME}, {"mimeType", FOLDER_MIME}}.dump();
    create.content_type = "application/json";
    res = send(std::move(create));
    if (res.status != 200) fail(res);
    return nlohmann::json::parse(res.body).value("id", std::string());
}

std::string drive_storage::head_revision(const std::string& file_id) {
    http_request req;
    req.method = "GET";
    req.path = "/drive/v3/files/" + file_id + "?fields=headRevisionId";
    const http_response res = send(std::move(req));
    if (res.status == 404) return {};
    if (res.status != 200) fail(res);
    return nlohmann::json::parse(res.body).value("headRevisionId", std::string());
}

std::vector<std::string> drive_storage::revisions(const std::string& file_id) {
    std::vector<std::string> out;
    std::string page;
    do {
        http_request req;
        req.method = "GET";
        req.path = "/drive/v3/files/" + file_id + "/revisions?pageSize=200&fields=nextPageToken,revisions(id)";
        if (!page.empty()) req.path += "&pageToken=" + dropbox::url_encode(page);
        const http_response res = send(std::move(req));
        if (res.status != 200) fail(res);
        const auto js = nlohmann::json::parse(res.body);
        for (const auto& r : js.value("revisions", nlohmann::json::array())) out.push_back(r.value("id", std::string()));
        page = js.value("nextPageToken", std::string());
    } while (!page.empty());
    return out;
}

std::string drive_storage::read_revision(const std::string& file_id, const std::string& revision) {
    http_request req;
    req.method = "GET";
    req.path = "/drive/v3/files/" + file_id + "/revisions/" + revision + "?alt=media";
    const http_response res = send(std::move(req));
    if (res.status != 200) fail(res);
    return res.body;
}

std::string drive_storage::put_content(const std::string& file_id, byte_view data) {
    http_request req;
    req.method = "PATCH";
    req.path = "/upload/drive/v3/files/" + file_id + "?uploadType=media&fields=headRevisionId";
    req.body.assign(reinterpret_cast<const char*>(data.data), data.size);
    req.content_type = "application/octet-stream";
    const http_response res = send(std::move(req));
    if (res.status != 200) fail(res);
    return nlohmann::json::parse(res.body).value("headRevisionId", std::string());
}

std::optional<remote_file> drive_storage::download() {
    const auto file = find_file();
    if (!file) return std::nullopt;
    // The listing only finds the file: it is eventually consistent and may
    // report an older head right after an upload. files.get is current.
    const std::string head = head_revision(file->id);
    if (head.empty()) return std::nullopt; // deleted meanwhile
    // Read exactly that revision: the head may move while we download.
    remote_file out;
    const std::string body = read_revision(file->id, head);
    out.data.assign(body.begin(), body.end());
    out.rev = head;
    return out;
}

std::string drive_storage::upload(byte_view data, const std::string& base_rev) {
    if (base_rev.empty()) {
        if (find_file()) throw sync_conflict_exception("the vault already exists in Google Drive");
        const std::string folder = folder_id();
        const std::string boundary = random_boundary();
        const std::string metadata =
            nlohmann::json{{"name", FILE_NAME}, {"parents", {folder}}, {"mimeType", "application/octet-stream"}}.dump();
        http_request req;
        req.path = "/upload/drive/v3/files?uploadType=multipart&fields=id,headRevisionId";
        req.content_type = "multipart/related; boundary=" + boundary;
        req.body = "--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n" + metadata +
                   "\r\n--" + boundary + "\r\nContent-Type: application/octet-stream\r\n\r\n" +
                   std::string(reinterpret_cast<const char*>(data.data), data.size) + "\r\n--" + boundary + "--";
        const http_response res = send(std::move(req));
        if (res.status != 200) fail(res);
        const auto created = nlohmann::json::parse(res.body);
        const std::string id = created.value("id", std::string());
        // Two devices may have created it at once: the oldest file wins.
        const auto files = find_files();
        if (!files.empty() && files.front().id != id) {
            http_request del;
            del.method = "DELETE";
            del.path = "/drive/v3/files/" + id;
            send(std::move(del));
            throw sync_conflict_exception("another device created the vault in Google Drive first");
        }
        return created.value("headRevisionId", std::string());
    }

    const auto file = find_file();
    if (!file) throw sync_conflict_exception("the vault was removed from Google Drive");
    if (head_revision(file->id) != base_rev) throw sync_conflict_exception("the Google Drive copy changed");
    const std::string head = put_content(file->id, data);

    // Check the history: was there another upload between our check and ours?
    const auto history = revisions(file->id);
    const auto it = std::find(history.begin(), history.end(), head);
    if (it != history.end() && it != history.begin()) {
        const std::string before = *(it - 1);
        if (before != base_rev) {
            // Ours replaced someone else's version: put theirs back on top
            // and let the caller merge again (both versions survive).
            const std::string theirs = read_revision(file->id, before);
            put_content(file->id, byte_view(theirs));
            throw sync_conflict_exception("another device uploaded at the same time");
        }
    }
    return head;
}

void drive_storage::remove() {
    const auto file = find_file();
    if (!file) return;
    http_request req;
    req.method = "DELETE";
    req.path = "/drive/v3/files/" + file->id;
    const http_response res = send(std::move(req));
    if (res.status != 204 && res.status != 200 && res.status != 404) fail(res);
}

std::string drive_storage::account_name() {
    http_request req;
    req.method = "GET";
    req.path = "/drive/v3/about?fields=user(emailAddress,displayName)";
    const http_response res = send(std::move(req));
    if (res.status != 200) fail(res);
    const auto user = nlohmann::json::parse(res.body).value("user", nlohmann::json::object());
    const std::string email = user.value("emailAddress", std::string());
    return email.empty() ? user.value("displayName", std::string()) : email;
}

void drive_storage::revoke() {
    http_request req;
    req.base_url = TOKEN_BASE;
    req.path = "/revoke";
    req.body = form_encode({{"token", m_refresh_token}});
    req.content_type = "application/x-www-form-urlencoded";
    const http_response res = m_http.post(req);
    if (res.status != 200 && res.status != 400) fail(res); // 400: already invalid
}

} // namespace pb::sync::google
