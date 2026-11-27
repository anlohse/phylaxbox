#ifndef PB_FAKE_DROPBOX_H_
#define PB_FAKE_DROPBOX_H_

// An in-memory Dropbox speaking the HTTP API the client uses (OAuth token
// endpoint, files/download, files/upload with revisions, account, token
// revocation). Several devices may share one instance. Thread-safe.

#include "fake_transport.h"
#include "models/pbexceptions.h"
#include "sync/http_transport.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <mutex>
#include <optional>
#include <set>
#include <string>

namespace pb_test {

class fake_dropbox : public pb::sync::http_transport {
public:
    std::atomic<bool> offline{false};
    std::atomic<int> uploads{0};

    pb::sync::http_response post(const pb::sync::http_request& req) override {
        if (offline) throw network_exception("simulated: no connection");
        std::lock_guard<std::mutex> lock(m_mutex);
        if (req.path == "/oauth2/token") return token(parse_form(req.body));

        const std::string auth = fake_transport::header(req, "Authorization");
        if (auth.rfind("Bearer ", 0) != 0 || !m_access.count(auth.substr(7))) {
            return reply(401, R"({"error_summary":"expired_access_token/"})");
        }
        if (req.path == "/2/files/download") {
            if (!m_file) return reply(409, R"({"error_summary":"path/not_found/"})");
            pb::sync::http_response r = reply(200, m_file->first);
            r.headers["dropbox-api-result"] = nlohmann::json{{"rev", m_file->second}}.dump();
            return r;
        }
        if (req.path == "/2/files/upload") {
            const auto arg = nlohmann::json::parse(fake_transport::header(req, "Dropbox-API-Arg"));
            const auto& mode = arg.at("mode");
            const bool add = mode.is_string() && mode.get<std::string>() == "add";
            const std::string expected = add ? "" : mode.at("update").get<std::string>();
            if ((add && m_file) || (!add && (!m_file || m_file->second != expected))) {
                return reply(409, R"({"error_summary":"path/conflict/file/"})");
            }
            m_file = std::make_pair(req.body, "rev-" + std::to_string(++m_rev));
            ++uploads;
            return reply(200, nlohmann::json{{"rev", m_file->second}}.dump());
        }
        if (req.path == "/2/files/delete_v2") {
            if (!m_file) return reply(409, R"({"error_summary":"path_lookup/not_found/"})");
            m_file.reset();
            return reply(200, "{}");
        }
        if (req.path == "/2/users/get_current_account") {
            return reply(200, R"({"email":"alice@example.com","name":{"display_name":"Alice"}})");
        }
        if (req.path == "/2/auth/token/revoke") {
            m_refresh.erase(m_owner.at(auth.substr(7)));
            ++revocations;
            return reply(200, "null");
        }
        return reply(400, "unexpected request " + req.path);
    }

    // The test's "user" pastes or reverts the cloud file directly.
    std::optional<std::string> file() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_file ? std::optional<std::string>(m_file->first) : std::nullopt;
    }
    void revoke_everything() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_refresh.clear();
        m_access.clear();
    }

    int revocations = 0;

private:
    static pb::sync::http_response reply(int status, std::string body) {
        pb::sync::http_response r;
        r.status = status;
        r.body = std::move(body);
        return r;
    }

    pb::sync::http_response token(const std::map<std::string, std::string>& form) {
        std::string refresh;
        if (form.at("grant_type") == "authorization_code") {
            if (form.at("code") != "auth-code") return reply(400, R"({"error":"invalid_grant"})");
            refresh = "refresh-" + std::to_string(++m_tokens);
            m_refresh.insert(refresh);
        } else {
            refresh = form.at("refresh_token");
            if (!m_refresh.count(refresh)) return reply(400, R"({"error":"invalid_grant"})");
        }
        const std::string access = "access-" + std::to_string(++m_tokens);
        m_access.insert(access);
        m_owner[access] = refresh;
        nlohmann::json js = {{"access_token", access}, {"token_type", "bearer"}, {"expires_in", 14400},
                             {"account_id", "dbid:alice"}};
        if (form.at("grant_type") == "authorization_code") js["refresh_token"] = refresh;
        return reply(200, js.dump());
    }

    std::mutex m_mutex;
    std::optional<std::pair<std::string, std::string>> m_file; // content, rev
    int m_rev = 0;
    int m_tokens = 0;
    std::set<std::string> m_refresh, m_access;
    std::map<std::string, std::string> m_owner; // access token -> refresh token
};

} // namespace pb_test

#endif // PB_FAKE_DROPBOX_H_
