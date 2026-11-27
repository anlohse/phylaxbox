#ifndef PB_FAKE_GOOGLE_DRIVE_H_
#define PB_FAKE_GOOGLE_DRIVE_H_

// An in-memory Google Drive speaking the parts of the HTTP API the client
// uses: the OAuth token and revoke endpoints, files.list by name, folder and
// multipart file creation, revisions (list and download), media updates,
// delete and about. Hooks let a test act as another device in the middle of
// an upload. Thread-safe.

#include "fake_transport.h"
#include "models/pbexceptions.h"
#include "sync/http_transport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pb_test {

class fake_google_drive : public pb::sync::http_transport {
public:
    struct file {
        std::string id, name, mime, parent;
        int created = 0;
        bool trashed = false;
        std::vector<std::pair<std::string, std::string>> revisions; // id, content (oldest first)
    };

    std::atomic<bool> offline{false};
    // Called (unlocked) before the next media update / file creation is applied.
    std::function<void()> before_next_update;
    std::function<void()> before_next_create;
    int revocations = 0;

    pb::sync::http_response post(const pb::sync::http_request& req) override {
        if (offline) throw network_exception("simulated: no connection");
        if (req.base_url == "https://oauth2.googleapis.com") return oauth(req);
        if (req.method == "PATCH" && before_next_update) {
            auto hook = std::move(before_next_update);
            before_next_update = nullptr;
            hook();
        }
        if (req.method == "POST" && req.path.rfind("/upload/drive/v3/files?", 0) == 0 && before_next_create) {
            auto hook = std::move(before_next_create);
            before_next_create = nullptr;
            hook();
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        const std::string auth = fake_transport::header(req, "Authorization");
        if (auth.rfind("Bearer ", 0) != 0 || !m_access.count(auth.substr(7))) return reply(401, R"({"error":{"message":"Invalid Credentials"}})");
        return drive(req);
    }

    // Test helpers (the "user" looks into their Drive).
    std::vector<file> files() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<file> out;
        for (const auto& [id, f] : m_files) out.push_back(f);
        return out;
    }
    std::string head_content(const std::string& name = "vault.phylaxbox") {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [id, f] : m_files) {
            if (f.name == name && !f.trashed && !f.revisions.empty()) return f.revisions.back().second;
        }
        return {};
    }
    // Another device writes directly (bypassing the client's checks).
    void write_head(const std::string& content) {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& [id, f] : m_files) {
            if (f.name == "vault.phylaxbox" && !f.trashed) f.revisions.emplace_back("r" + std::to_string(++m_seq), content);
        }
    }
    void create_file_directly(const std::string& content) {
        std::lock_guard<std::mutex> lock(m_mutex);
        file f{"f" + std::to_string(++m_seq), "vault.phylaxbox", "application/octet-stream", "", ++m_created, false, {}};
        f.revisions.emplace_back("r" + std::to_string(++m_seq), content);
        m_files[f.id] = f;
    }
    void revoke_everything() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_refresh.clear();
        m_access.clear();
    }

private:
    static pb::sync::http_response reply(int status, std::string body) {
        pb::sync::http_response r;
        r.status = status;
        r.body = std::move(body);
        return r;
    }

    pb::sync::http_response oauth(const pb::sync::http_request& req) {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto form = parse_form(req.body);
        if (req.path == "/revoke") {
            m_refresh.erase(form.at("token"));
            ++revocations;
            return reply(200, "{}");
        }
        if (form.at("client_secret") != "secret") return reply(401, R"({"error":"invalid_client"})");
        std::string refresh;
        const bool by_code = form.at("grant_type") == "authorization_code";
        if (by_code) {
            if (form.at("code") != "auth-code" || form.at("code_verifier").empty()) return reply(400, R"({"error":"invalid_grant"})");
            refresh = "g-refresh-" + std::to_string(++m_seq);
            m_refresh.insert(refresh);
        } else {
            refresh = form.at("refresh_token");
            if (!m_refresh.count(refresh)) return reply(400, R"({"error":"invalid_grant"})");
        }
        const std::string access = "g-access-" + std::to_string(++m_seq);
        m_access.insert(access);
        nlohmann::json js = {{"access_token", access}, {"expires_in", 3599}, {"token_type", "Bearer"}};
        if (by_code) js["refresh_token"] = refresh;
        return reply(200, js.dump());
    }

    static std::string query_param(const std::string& path, const std::string& name) {
        const auto q = path.find('?');
        if (q == std::string::npos) return {};
        const auto params = parse_form(path.substr(q + 1));
        const auto it = params.find(name);
        return it == params.end() ? std::string() : it->second;
    }

    file* live(const std::string& id) {
        const auto it = m_files.find(id);
        return it == m_files.end() || it->second.trashed ? nullptr : &it->second;
    }

    pb::sync::http_response drive(const pb::sync::http_request& req) {
        const std::string path = req.path.substr(0, req.path.find('?'));
        if (req.method == "GET" && path == "/drive/v3/about") {
            return reply(200, R"({"user":{"emailAddress":"alice@gmail.com","displayName":"Alice"}})");
        }
        if (req.method == "GET" && path == "/drive/v3/files") {
            const std::string q = query_param(req.path, "q");
            const bool folders = q.find("google-apps.folder") != std::string::npos;
            std::vector<const file*> found;
            for (const auto& [id, f] : m_files) {
                if (f.trashed) continue;
                if (folders ? f.mime == "application/vnd.google-apps.folder"
                            : (f.name == "vault.phylaxbox" && f.mime != "application/vnd.google-apps.folder")) {
                    found.push_back(&f);
                }
            }
            std::sort(found.begin(), found.end(), [](const file* a, const file* b) { return a->created < b->created; });
            nlohmann::json list = nlohmann::json::array();
            for (const file* f : found) {
                nlohmann::json item = {{"id", f->id}};
                if (!f->revisions.empty()) item["headRevisionId"] = f->revisions.back().first;
                list.push_back(item);
            }
            return reply(200, nlohmann::json{{"files", list}}.dump());
        }
        if (req.method == "POST" && path == "/drive/v3/files") { // folder
            const auto meta = nlohmann::json::parse(req.body);
            file f{"d" + std::to_string(++m_seq), meta.at("name").get<std::string>(), meta.at("mimeType").get<std::string>(),
                   "", ++m_created, false, {}};
            m_files[f.id] = f;
            return reply(200, nlohmann::json{{"id", f.id}}.dump());
        }
        if (req.method == "POST" && path == "/upload/drive/v3/files") { // multipart create
            const std::string ct = req.content_type;
            const std::string boundary = "--" + ct.substr(ct.find("boundary=") + 9);
            const auto p1 = req.body.find("\r\n\r\n") + 4;
            const auto e1 = req.body.find("\r\n" + boundary, p1);
            const auto meta = nlohmann::json::parse(req.body.substr(p1, e1 - p1));
            const auto p2 = req.body.find("\r\n\r\n", e1) + 4;
            const auto e2 = req.body.rfind("\r\n" + boundary + "--");
            file f{"f" + std::to_string(++m_seq), meta.at("name").get<std::string>(), meta.value("mimeType", std::string()),
                   meta.at("parents")[0].get<std::string>(), ++m_created, false, {}};
            f.revisions.emplace_back("r" + std::to_string(++m_seq), req.body.substr(p2, e2 - p2));
            m_files[f.id] = f;
            return reply(200, nlohmann::json{{"id", f.id}, {"headRevisionId", f.revisions.back().first}}.dump());
        }
        const std::string files_prefix = "/drive/v3/files/";
        const std::string upload_prefix = "/upload/drive/v3/files/";
        if (req.method == "PATCH" && path.rfind(upload_prefix, 0) == 0) {
            file* f = live(path.substr(upload_prefix.size()));
            if (!f) return reply(404, "{}");
            f->revisions.emplace_back("r" + std::to_string(++m_seq), req.body);
            return reply(200, nlohmann::json{{"headRevisionId", f->revisions.back().first}}.dump());
        }
        if (path.rfind(files_prefix, 0) == 0) {
            const std::string rest = path.substr(files_prefix.size());
            const auto slash = rest.find('/');
            file* f = live(rest.substr(0, slash));
            if (!f) return reply(404, R"({"error":{"message":"File not found"}})");
            if (slash == std::string::npos) {
                if (req.method == "DELETE") {
                    f->trashed = true;
                    return reply(204, "");
                }
                return reply(200, nlohmann::json{{"headRevisionId", f->revisions.back().first}}.dump());
            }
            const std::string sub = rest.substr(slash + 1); // "revisions" or "revisions/<id>"
            if (sub == "revisions") {
                nlohmann::json list = nlohmann::json::array();
                for (const auto& [rid, content] : f->revisions) list.push_back({{"id", rid}});
                return reply(200, nlohmann::json{{"revisions", list}}.dump());
            }
            const std::string rid = sub.substr(sub.find('/') + 1);
            for (const auto& [id, content] : f->revisions) {
                if (id == rid) return reply(200, content);
            }
            return reply(404, "{}");
        }
        return reply(400, "unexpected request " + req.method + " " + req.path);
    }

    std::mutex m_mutex;
    std::map<std::string, file> m_files;
    int m_seq = 0, m_created = 0;
    std::set<std::string> m_refresh, m_access;
};

} // namespace pb_test

#endif // PB_FAKE_GOOGLE_DRIVE_H_
