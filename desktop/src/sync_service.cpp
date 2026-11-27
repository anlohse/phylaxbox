#include "sync_service.h"

#include "bridge_reply.h"
#include "credential_store.h"
#include "dropbox_link.h"
#include "google_link.h"
#include "models/pbexceptions.h"
#include "sync/dropbox_storage.h"
#include "sync/google_drive.h"

#include <sodium.h>

#include <exception>
#include <future>

namespace pb::app {

namespace {

const char* outcome_name(sync::sync_outcome o) {
    switch (o) {
    case sync::sync_outcome::up_to_date: return "up_to_date";
    case sync::sync_outcome::uploaded: return "uploaded";
    case sync::sync_outcome::downloaded: return "downloaded";
    case sync::sync_outcome::merged: return "merged";
    case sync::sync_outcome::locked: return "locked";
    case sync::sync_outcome::offline: return "offline";
    case sync::sync_outcome::not_linked: return "not_linked";
    case sync::sync_outcome::rollback: return "rollback";
    case sync::sync_outcome::foreign: return "foreign";
    default: return "failed";
    }
}

std::string hex_digest(const std::string& text) {
    unsigned char digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(digest, reinterpret_cast<const unsigned char*>(text.data()), text.size());
    char hex[2 * 16 + 1];
    sodium_bin2hex(hex, sizeof(hex), digest, 16);
    return hex;
}

} // namespace

sync_service::sync_service(vault_store& store, std::string device_id, sync::http_transport& http,
                           cloud_keys keys, hooks h, int dropbox_port)
    : sync_service(store, std::move(device_id), http, std::move(keys), std::move(h), dropbox_port, timings{}) {}

sync_service::sync_service(vault_store& store, std::string device_id, sync::http_transport& http,
                           cloud_keys keys, hooks h, int dropbox_port, timings t)
    : m_store(store), m_device_id(std::move(device_id)), m_http(http), m_keys(std::move(keys)),
      m_hooks(std::move(h)), m_dropbox_port(dropbox_port), m_timings(t), m_retry(t.first_retry),
      m_thread([this] { loop(); }) {
    if (!m_hooks.store_secret) m_hooks.store_secret = credentials::store;
    if (!m_hooks.load_secret) m_hooks.load_secret = credentials::load;
    if (!m_hooks.erase_secret) m_hooks.erase_secret = credentials::erase;
}

sync_service::~sync_service() { stop(); }

void sync_service::stop() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stopping = true;
    }
    m_cv.notify_all();
    if (m_thread.joinable()) m_thread.join();
}

void sync_service::on_worker(const std::function<void()>& job) {
    std::exception_ptr error;
    auto guarded = [&] {
        try {
            job();
        } catch (...) {
            error = std::current_exception();
        }
    };
    if (m_hooks.run_on_worker) m_hooks.run_on_worker(guarded);
    else guarded();
    if (error) std::rethrow_exception(error);
}

// --- triggers ---------------------------------------------------------------------

void sync_service::vault_changed() {
    std::lock_guard<std::mutex> lock(m_mutex);
    const auto at = std::chrono::steady_clock::now() + m_timings.debounce;
    if (!m_due || *m_due > at || *m_due < std::chrono::steady_clock::now()) m_due = at;
    m_cv.notify_all();
}

void sync_service::vault_unlocked() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_due = std::chrono::steady_clock::now();
    m_retry = m_timings.first_retry;
    m_cv.notify_all();
}

void sync_service::vault_locked() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_due.reset();
}

// --- UI ---------------------------------------------------------------------------

std::string sync_service::status(const std::string&) {
    // Called on the vault thread: read the saved connection directly.
    const auto state = sync::sync_state::load(m_store.path());
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_phase != "connecting") {
        m_provider = state.provider;
        m_account = state.account;
        if (!state.last_sync_at.empty()) m_last_sync_at = state.last_sync_at;
    }
    return status_json();
}

bool sync_service::offers(const std::string& provider) const {
    if (provider == "dropbox") return !m_keys.dropbox_app_key.empty();
    if (provider == "google") return !m_keys.google_client_id.empty();
    return false;
}

// [provider] (default "dropbox", the first provider).
std::string sync_service::start_job(job j, const std::string& request) {
    std::string provider = "dropbox";
    try {
        const json args = json::parse(request);
        if (args.is_array() && !args.empty() && args[0].is_string()) {
            const auto& v = args[0].get_ref<const secure_string&>();
            provider.assign(v.data(), v.size());
        }
    } catch (...) {
        return fail("bad_request", "Invalid request.");
    }
    if (!offers(provider)) return fail("sync_unavailable", "This build does not offer that cloud provider.");
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_job != job::none || m_phase == "connecting") return fail("busy", "Already connecting.");
    m_job = j;
    m_job_provider = provider;
    m_cv.notify_all();
    return ok();
}

std::string sync_service::connect(const std::string& request) { return start_job(job::connect, request); }

std::string sync_service::open_from_cloud(const std::string& request) {
    if (m_store.exists()) return fail("vault_exists", "A vault already exists at this location.");
    return start_job(job::open_from_cloud, request);
}

std::string sync_service::disconnect(const std::string& request) {
    bool delete_copy = false;
    try {
        const json args = json::parse(request);
        if (args.is_array() && !args.empty() && args[0].is_boolean()) delete_copy = args[0].get<bool>();
    } catch (...) {
        return fail("bad_request", "Invalid request.");
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    m_delete_cloud_copy = delete_copy;
    m_job = job::disconnect;
    m_cv.notify_all();
    return ok();
}

std::string sync_service::sync_now(const std::string&) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_due = std::chrono::steady_clock::now();
    m_retry = m_timings.first_retry;
    m_cv.notify_all();
    return ok();
}

std::string sync_service::status_json() {
    json offered = json::array();
    for (const char* p : {"dropbox", "google"}) {
        if (offers(p)) offered.push_back(p);
    }
    return to_reply(ok_json({{"available", !offered.empty()},
                             {"providers", std::move(offered)},
                             {"provider", to_secure(m_provider)},
                             {"account", to_secure(m_account)},
                             {"phase", to_secure(m_phase)},
                             {"error", to_secure(m_error)},
                             {"detail", to_secure(m_detail.substr(0, 300))},
                             {"lastSyncAt", to_secure(m_last_sync_at)},
                             {"persisted", m_persisted},
                             {"event", to_secure(m_event)},
                             {"seq", m_seq}}));
}

void sync_service::publish(const std::function<void()>& change) {
    std::string js;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        change();
        ++m_seq;
        js = status_json();
    }
    if (m_hooks.on_status) m_hooks.on_status(js);
}

// --- background thread ----------------------------------------------------------------

void sync_service::loop() {
    for (;;) {
        job next = job::none;
        bool run_sync = false;
        bool delete_copy = false;
        std::string provider;
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            auto ready = [&] {
                return m_stopping || m_job != job::none ||
                       (m_due && *m_due <= std::chrono::steady_clock::now());
            };
            while (!ready()) {
                if (m_due) m_cv.wait_until(lock, *m_due);
                else m_cv.wait(lock);
            }
            if (m_stopping) return;
            next = m_job;
            delete_copy = m_delete_cloud_copy;
            provider = m_job_provider;
            m_job = job::none;
            if (next == job::none) {
                run_sync = true;
                m_due.reset();
            }
        }
        try {
            if (next == job::connect) do_connect(provider, false);
            else if (next == job::open_from_cloud) do_connect(provider, true);
            else if (next == job::disconnect) do_disconnect(delete_copy);
            else if (run_sync) do_sync();
        } catch (...) {
            publish([&] {
                m_phase = "error";
                m_error = "failed";
                m_event.clear();
            });
        }
    }
}

std::string sync_service::token_key(const std::string& provider) {
    std::string path;
    on_worker([&] {
        const auto u8 = m_store.path().u8string();
        path.assign(u8.begin(), u8.end());
    });
    return provider + ":" + hex_digest(path);
}

std::string sync_service::link(const std::string& provider) {
    if (provider == "google") {
        return link_google(m_http, m_keys.google_client_id, m_keys.google_client_secret, m_hooks.open_browser);
    }
    return link_dropbox(m_http, m_keys.dropbox_app_key, m_hooks.open_browser, m_dropbox_port);
}

std::unique_ptr<sync::cloud_storage> sync_service::storage(const std::string& provider, const std::string& token) {
    if (provider == "google") {
        return std::make_unique<sync::google::drive_storage>(m_http, m_keys.google_client_id,
                                                             m_keys.google_client_secret, token);
    }
    return std::make_unique<sync::dropbox_storage>(m_http, m_keys.dropbox_app_key, token);
}

std::optional<std::string> sync_service::load_token(const std::string& key) {
    if (auto token = m_hooks.load_secret(key)) return token;
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_memory_key == key && !m_memory_token.empty()) return m_memory_token;
    return std::nullopt;
}

void sync_service::do_connect(const std::string& provider, bool open_from_cloud) {
    publish([&] {
        m_phase = "connecting";
        m_error.clear();
        m_event.clear();
    });
    const std::string key = token_key(provider);
    std::string token;
    try {
        token = link(provider);
    } catch (const pbexception& e) {
        const char* code = e.errorcode() == ErrorCodes::OAUTH_TIMEOUT       ? "connect_timeout"
                           : e.errorcode() == ErrorCodes::NETWORK_ERROR     ? "offline"
                                                                            : "connect_failed";
        publish([&] {
            m_phase = "error";
            m_error = code;
        });
        return;
    }

    const auto cloud = storage(provider, token);
    std::string account;
    try {
        account = cloud->account_name();
    } catch (const pbexception&) {
        // Only for display.
    }
    const bool persisted = m_hooks.store_secret(key, token);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_memory_key = persisted ? std::string() : key;
        m_memory_token = persisted ? std::string() : token;
    }

    sync::sync_state state;
    state.provider = provider;
    state.account = account;
    if (open_from_cloud) {
        bool fetched = false;
        try {
            on_worker([&] { fetched = sync::sync_engine::fetch_initial(m_store, *cloud, state); });
        } catch (const network_exception&) {
            publish([&] {
                m_phase = "error";
                m_error = "offline";
            });
            return;
        }
        if (!fetched) {
            m_hooks.erase_secret(key);
            publish([&] {
                m_phase = "error";
                m_error = "no_cloud_vault";
                m_memory_token.clear();
            });
            return;
        }
        publish([&] {
            m_phase = "idle";
            m_provider = state.provider;
            m_account = account;
            m_persisted = persisted;
            m_event = "fetched";
        });
        return;
    }

    on_worker([&] {
        auto saved = sync::sync_state::load(m_store.path());
        saved.provider = state.provider;
        saved.account = account;
        saved.save(m_store.path());
    });
    publish([&] {
        m_phase = "idle";
        m_provider = state.provider;
        m_account = account;
        m_persisted = persisted;
        m_event = "connected";
        m_due = std::chrono::steady_clock::now(); // first synchronization right away
    });
}

void sync_service::do_disconnect(bool delete_cloud_copy) {
    std::string provider;
    on_worker([&] { provider = sync::sync_state::load(m_store.path()).provider; });
    if (provider.empty()) provider = "dropbox";
    const std::string key = token_key(provider);
    if (const auto token = load_token(key); token && offers(provider)) {
        const auto cloud = storage(provider, *token);
        if (delete_cloud_copy) {
            try {
                cloud->remove();
            } catch (const std::exception&) {
                publish([&] {
                    m_phase = "error";
                    m_error = "delete_failed"; // still connected: the user can retry
                });
                return;
            }
        }
        // Google revokes the whole grant (every computer of this account) and
        // Dropbox only this token: on Google, revoke only when every computer
        // stops anyway (the cloud copy is deleted); otherwise just forget the
        // token here. Access can still be removed in the Google account.
        try {
            if (provider != "google" || delete_cloud_copy) cloud->revoke();
        } catch (const std::exception&) {
            // Offline or already revoked: forget it here anyway; the user
            // can also remove the app in the account's security settings.
        }
    }
    m_hooks.erase_secret(key);
    on_worker([&] { sync::sync_state::clear(m_store.path()); });
    publish([&] {
        m_memory_token.clear();
        m_provider.clear();
        m_account.clear();
        m_last_sync_at.clear();
        m_phase = "idle";
        m_error.clear();
        m_event = "disconnected";
        m_due.reset();
    });
}

void sync_service::do_sync() {
    bool unlocked = false;
    sync::sync_state state;
    on_worker([&] {
        unlocked = m_store.is_unlocked();
        state = sync::sync_state::load(m_store.path());
    });
    if (!unlocked || !offers(state.provider)) return;

    const auto token = load_token(token_key(state.provider));
    if (!token) {
        publish([&] {
            m_phase = "error";
            m_error = "not_linked";
            m_event.clear();
        });
        return;
    }
    publish([&] {
        m_phase = "syncing";
        m_event.clear();
    });

    const auto cloud = storage(state.provider, *token);
    sync::sync_engine engine(m_store, m_device_id, [this](const std::function<void()>& job) { on_worker(job); });
    const sync::sync_report report = engine.run(*cloud);
    std::string last_sync_at;
    on_worker([&] { last_sync_at = sync::sync_state::load(m_store.path()).last_sync_at; });

    const auto now = std::chrono::steady_clock::now();
    publish([&] {
        if (!last_sync_at.empty()) m_last_sync_at = last_sync_at;
        m_event = outcome_name(report.outcome);
        m_error.clear();
        m_detail = report.message;
        switch (report.outcome) {
        case sync::sync_outcome::up_to_date:
        case sync::sync_outcome::uploaded:
        case sync::sync_outcome::downloaded:
        case sync::sync_outcome::merged:
            m_phase = "idle";
            m_retry = m_timings.first_retry;
            if (!m_due) m_due = now + m_timings.period;
            if (report.password_changed) m_event += "_password";
            if (report.stats.new_conflicts > 0) m_event += "_conflicts";
            break;
        case sync::sync_outcome::locked:
            m_phase = "idle";
            break;
        case sync::sync_outcome::offline:
            m_phase = "offline";
            if (!m_due) m_due = now + m_retry;
            m_retry = std::min(m_retry * 2, m_timings.max_retry);
            break;
        case sync::sync_outcome::failed:
            m_phase = "error";
            m_error = "failed";
            if (!m_due) m_due = now + m_retry;
            m_retry = std::min(m_retry * 2, m_timings.max_retry);
            break;
        default: // not_linked, rollback, foreign: the user has to act
            m_phase = "error";
            m_error = outcome_name(report.outcome);
            break;
        }
    });
}

} // namespace pb::app
