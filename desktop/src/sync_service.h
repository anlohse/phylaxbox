#ifndef PB_SYNC_SERVICE_H_
#define PB_SYNC_SERVICE_H_

#include "storage/vault_store.h"
#include "sync/http_transport.h"
#include "sync/sync_engine.h"

#include <chrono>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace pb::app {

// Keeps the vault synchronized with Dropbox (spec §6): connecting and
// disconnecting the account, and synchronization passes after changes
// (debounced), after unlocking, periodically, and again later when offline.
//
// Network work runs on this service's own thread; everything touching the
// vault runs through `run_on_worker` (the app's vault thread). The refresh
// token lives in the OS credential store; where there is none it is kept in
// memory for this session only.
class sync_service {
public:
    static constexpr std::chrono::seconds DEBOUNCE{5};
    static constexpr std::chrono::minutes PERIOD{5};
    static constexpr std::chrono::seconds FIRST_RETRY{30};
    static constexpr std::chrono::minutes MAX_RETRY{10};

    struct hooks {
        std::function<void(const std::function<void()>& job)> run_on_worker;
        // The status changed (JSON, see status()); any thread.
        std::function<void(const std::string& status_json)> on_status;
        std::function<bool(const std::string& url)> open_browser;
        // Secret storage; the OS credential store when not set (tests replace it).
        std::function<bool(const std::string& key, const std::string& secret)> store_secret;
        std::function<std::optional<std::string>(const std::string& key)> load_secret;
        std::function<void(const std::string& key)> erase_secret;
    };

    struct timings {
        std::chrono::milliseconds debounce = DEBOUNCE;
        std::chrono::milliseconds period = PERIOD;
        std::chrono::milliseconds first_retry = FIRST_RETRY;
        std::chrono::milliseconds max_retry = MAX_RETRY;
    };

    // An empty `app_key` means this build has no Dropbox app: nothing is offered.
    sync_service(vault_store& store, std::string device_id, sync::http_transport& http, std::string app_key,
                 hooks h, int oauth_port = 8881);
    sync_service(vault_store& store, std::string device_id, sync::http_transport& http, std::string app_key,
                 hooks h, int oauth_port, timings t);
    ~sync_service();
    sync_service(const sync_service&) = delete;
    sync_service& operator=(const sync_service&) = delete;

    void stop();

    // --- triggers (any thread) ----------------------------------------------
    void vault_changed();  // synchronize a few seconds after the last change
    void vault_unlocked(); // synchronize now
    void vault_locked();

    // --- desktop UI (JSON in, JSON out, like vault_bridge) --------------------
    // [] -> {available, provider, account, phase, error, detail, lastSyncAt, persisted, event, seq}
    //   phase: "idle" | "connecting" | "syncing" | "offline" | "error"
    std::string status(const std::string& request);
    // [] -> {}   connect this vault (opens the browser; the result arrives as a status)
    std::string connect(const std::string& request);
    // [] -> {}   new device: connect and download the vault (no local vault yet)
    std::string open_from_cloud(const std::string& request);
    // [] or [deleteCloudCopy] -> {}   revoke the token and forget the account;
    // the cloud copy stays unless asked (other computers then stop synchronizing)
    std::string disconnect(const std::string& request);
    // [] -> {}
    std::string sync_now(const std::string& request);

private:
    enum class job { none, connect, open_from_cloud, disconnect };

    void loop();
    void do_connect(bool open_from_cloud);
    void do_disconnect(bool delete_cloud_copy);
    void do_sync();
    std::string token_key(); // per vault file, read on the vault thread
    std::optional<std::string> load_token(const std::string& key);
    void publish(const std::function<void()>& change); // updates the status and notifies
    std::string status_json(); // with m_mutex held
    void on_worker(const std::function<void()>& job);

    vault_store& m_store;
    std::string m_device_id;
    sync::http_transport& m_http;
    std::string m_app_key;
    hooks m_hooks;
    int m_oauth_port;

    std::mutex m_mutex;
    std::condition_variable m_cv;
    bool m_stopping = false;
    job m_job = job::none;
    bool m_delete_cloud_copy = false;
    std::optional<std::chrono::steady_clock::time_point> m_due; // next synchronization
    timings m_timings;
    std::chrono::milliseconds m_retry;
    std::string m_memory_token; // when the OS has no credential store
    std::string m_memory_key;

    // Status shown in the UI.
    std::string m_provider, m_account, m_phase = "idle", m_error, m_last_sync_at, m_event;
    std::string m_detail; // technical detail of the last failure (no secrets), for support
    bool m_persisted = true;
    unsigned m_seq = 0;

    std::thread m_thread; // last: starts after everything above exists
};

} // namespace pb::app

#endif // PB_SYNC_SERVICE_H_
