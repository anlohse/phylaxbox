// The desktop sync service end to end, against an in-memory Dropbox: the
// OAuth flow through the real loopback listener (the "browser" follows the
// redirect), the vault worker thread, debounced and retried synchronization.
#include "fake_dropbox.h"
#include "fake_google_drive.h"
#include "fake_transport.h"
#include "models/entry_ops.h"
#include "oauth_loopback.h"
#include "serial_worker.h"
#include "sync_service.h"
#include "test_helpers.h"
#include "vault_bridge.h"

#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <condition_variable>
#include <future>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

using json = nlohmann::json;
using pb_test::fake_dropbox;
using pb_test::temp_dir;

namespace {

const std::string kPassword = "correct horse battery";

// The user's browser: approves on "Dropbox" and follows the redirect back to
// the app's loopback listener.
bool approve_in_browser(const std::string& url, std::vector<std::thread>& threads) {
    const auto q = pb_test::parse_form(url.substr(url.find('?') + 1));
    const auto redirect = q.at("redirect_uri");
    const int port = std::stoi(redirect.substr(redirect.rfind(':') + 1));
    const std::string state = q.at("state");
    threads.emplace_back([port, state] {
        httplib::Client cli("127.0.0.1", port);
        cli.set_connection_timeout(5);
        cli.Get(std::string(pb::app::oauth_loopback_receiver::CALLBACK_PATH) + "?code=auth-code&state=" + state);
    });
    return true;
}

struct device {
    temp_dir dir;
    pb::vault_store store{dir.path() / "vault.phylaxbox", pb_test::fast_kdf()};
    pb::app::serial_worker worker;
    std::map<std::string, std::string> secrets; // the "OS credential store"
    std::vector<std::thread> browser;
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<json> statuses;
    std::unique_ptr<pb::app::sync_service> service;

    device(pb::sync::http_transport& cloud, const std::string& id,
           pb::app::sync_service::cloud_keys keys = {"app-key", "", ""}) {
        pb::app::sync_service::hooks h;
        h.run_on_worker = [this](const std::function<void()>& job) {
            std::promise<void> done;
            if (!worker.post([&] {
                    job();
                    done.set_value();
                })) {
                return;
            }
            done.get_future().wait();
        };
        h.open_browser = [this](const std::string& url) { return approve_in_browser(url, browser); };
        h.on_status = [this](const std::string& s) {
            std::lock_guard<std::mutex> lock(mutex);
            statuses.push_back(json::parse(s));
            cv.notify_all();
        };
        h.store_secret = [this](const std::string& k, const std::string& v) {
            std::lock_guard<std::mutex> lock(mutex);
            secrets[k] = v;
            return true;
        };
        h.load_secret = [this](const std::string& k) -> std::optional<std::string> {
            std::lock_guard<std::mutex> lock(mutex);
            const auto it = secrets.find(k);
            return it == secrets.end() ? std::nullopt : std::optional<std::string>(it->second);
        };
        h.erase_secret = [this](const std::string& k) {
            std::lock_guard<std::mutex> lock(mutex);
            secrets.erase(k);
        };
        pb::app::sync_service::timings t;
        t.debounce = std::chrono::milliseconds(50);
        t.period = std::chrono::hours(1);
        t.first_retry = std::chrono::milliseconds(100);
        t.max_retry = std::chrono::milliseconds(200);
        service = std::make_unique<pb::app::sync_service>(store, id, cloud, keys, h, 0, t);
    }

    ~device() {
        service->stop();
        worker.stop();
        for (auto& t : browser) t.join();
    }

    // Waits for a status whose event starts with `event` (or has that error).
    json wait_for(const std::string& event) {
        std::unique_lock<std::mutex> lock(mutex);
        json found;
        const bool ok = cv.wait_for(lock, std::chrono::seconds(20), [&] {
            for (const auto& s : statuses) {
                const std::string e = s.value("event", ""), err = s.value("error", "");
                if (e.rfind(event, 0) == 0 || (!err.empty() && err == event)) {
                    found = s;
                    return true;
                }
            }
            return false;
        });
        EXPECT_TRUE(ok) << "no status " << event << "; last: " << (statuses.empty() ? json() : statuses.back()).dump();
        statuses.clear();
        return found;
    }

    void on_vault(const std::function<void()>& job) {
        std::promise<void> done;
        worker.post([&] {
            job();
            done.set_value();
        });
        done.get_future().wait();
    }

    void add(const char* title) {
        on_vault([&] {
            pb::entry_fields f;
            f.title = title;
            f.password = "secret";
            pb::add_entry(store.document(), std::move(f), "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c", pb::utc_now());
            store.save();
        });
        service->vault_changed();
    }

    bool has(const char* title) {
        bool found = false;
        on_vault([&] {
            for (const auto& e : store.document().entries) found = found || e.title == title;
        });
        return found;
    }
};

} // namespace

TEST(SyncService, NotOfferedWithoutAnAppKey) {
    fake_dropbox dropbox;
    temp_dir dir;
    pb::vault_store store(dir.path() / "v.phylaxbox", pb_test::fast_kdf());
    pb::app::sync_service service(store, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c", dropbox,
                                  pb::app::sync_service::cloud_keys{}, {});
    EXPECT_EQ(json::parse(service.status("[]")).at("available"), false);
    EXPECT_EQ(json::parse(service.connect("[]")).at("code"), "sync_unavailable");
}

TEST(SyncService, ConnectUploadAndJoinFromAnotherDevice) {
    fake_dropbox dropbox;
    device a(dropbox, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    a.on_vault([&] { a.store.create(kPassword, false); });
    a.add("Bank");

    ASSERT_EQ(json::parse(a.service->connect("[]")).at("ok"), true);
    const json connected = a.wait_for("connected");
    EXPECT_EQ(connected.at("account"), "alice@example.com");
    EXPECT_EQ(connected.at("persisted"), true);
    EXPECT_EQ(a.secrets.size(), 1u) << "the refresh token is in the credential store";
    a.wait_for("uploaded");
    ASSERT_TRUE(dropbox.file());
    EXPECT_EQ(json::parse(a.service->status("[]")).at("provider"), "dropbox");

    // A new computer: open the vault from Dropbox, unlock it.
    device b(dropbox, "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    ASSERT_EQ(json::parse(b.service->open_from_cloud("[]")).at("ok"), true);
    b.wait_for("fetched");
    b.on_vault([&] { b.store.unlock(kPassword); });
    EXPECT_TRUE(b.has("Bank"));
    b.service->vault_unlocked();
    b.wait_for("up_to_date");

    // Edits travel both ways, debounced.
    b.add("Mail");
    b.wait_for("uploaded");
    a.service->sync_now("[]");
    a.wait_for("downloaded");
    EXPECT_TRUE(a.has("Mail"));
}

TEST(SyncService, OfflineThenBackOnline) {
    fake_dropbox dropbox;
    device a(dropbox, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    a.on_vault([&] { a.store.create(kPassword, false); });
    a.service->connect("[]");
    a.wait_for("uploaded");

    dropbox.offline = true;
    a.add("Written offline");
    const json offline = a.wait_for("offline");
    EXPECT_EQ(offline.at("phase"), "offline");
    dropbox.offline = false;
    a.wait_for("uploaded"); // retried on its own
    EXPECT_GE(dropbox.uploads, 2);
}

TEST(SyncService, DisconnectRevokesTheToken) {
    fake_dropbox dropbox;
    device a(dropbox, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    a.on_vault([&] { a.store.create(kPassword, false); });
    a.service->connect("[]");
    a.wait_for("uploaded");

    a.service->disconnect("[]");
    a.wait_for("disconnected");
    EXPECT_EQ(dropbox.revocations, 1);
    EXPECT_TRUE(a.secrets.empty());
    EXPECT_EQ(json::parse(a.service->status("[]")).at("provider"), "");
    EXPECT_TRUE(dropbox.file()) << "the cloud copy stays";

    // Connected again (the cloud copy is merged in: no common base any more),
    // then disconnected deleting the cloud copy.
    a.service->connect("[]");
    a.wait_for("merged");
    a.service->disconnect("[true]");
    a.wait_for("disconnected");
    EXPECT_FALSE(dropbox.file());
    EXPECT_EQ(dropbox.revocations, 2);
}

TEST(SyncService, RevokedElsewhereAsksToConnectAgain) {
    fake_dropbox dropbox;
    device a(dropbox, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    a.on_vault([&] { a.store.create(kPassword, false); });
    a.service->connect("[]");
    a.wait_for("uploaded");

    dropbox.revoke_everything(); // e.g. removed in the Dropbox account settings
    a.add("Later");
    const json s = a.wait_for("not_linked");
    EXPECT_EQ(s.at("phase"), "error");
}

TEST(SyncService, OpenFromAnEmptyCloud) {
    fake_dropbox dropbox;
    device b(dropbox, "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    b.service->open_from_cloud("[]");
    b.wait_for("no_cloud_vault");
    EXPECT_TRUE(b.secrets.empty());
    EXPECT_FALSE(b.store.exists());
}

TEST(SyncService, GoogleDrive) {
    pb_test::fake_google_drive drive;
    const pb::app::sync_service::cloud_keys keys{"", "client.apps.googleusercontent.com", "secret"};
    device a(drive, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c", keys);
    const json offered = json::parse(a.service->status("[]"));
    EXPECT_EQ(offered.at("providers"), json::array({"google"}));
    EXPECT_EQ(json::parse(a.service->connect(R"(["dropbox"])")).at("code"), "sync_unavailable");

    a.on_vault([&] { a.store.create(kPassword, false); });
    a.add("Bank");
    ASSERT_EQ(json::parse(a.service->connect(R"(["google"])")).at("ok"), true);
    const json connected = a.wait_for("connected");
    EXPECT_EQ(connected.at("provider"), "google");
    EXPECT_EQ(connected.at("account"), "alice@gmail.com");
    a.wait_for("uploaded");
    EXPECT_FALSE(drive.head_content().empty());

    device b(drive, "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c", keys);
    b.service->open_from_cloud(R"(["google"])");
    b.wait_for("fetched");
    b.on_vault([&] { b.store.unlock(kPassword); });
    EXPECT_TRUE(b.has("Bank"));

    // Disconnecting one computer must not cut the others off (Google revokes
    // the whole grant): no revocation unless the cloud copy goes too.
    b.service->disconnect("[]");
    b.wait_for("disconnected");
    EXPECT_EQ(drive.revocations, 0);
    a.service->sync_now("[]");
    a.wait_for("up_to_date");

    a.service->disconnect("[true]");
    a.wait_for("disconnected");
    EXPECT_EQ(drive.revocations, 1);
    EXPECT_TRUE(drive.head_content().empty()) << "the cloud copy was deleted";
}
