#include "sync/sync_engine.h"

#include "models/pbexceptions.h"
#include "storage/file_io.h"

#include <nlohmann/json.hpp>

#include <exception>
#include <optional>

namespace pb::sync {

namespace {

constexpr int MAX_ATTEMPTS = 3; // lost upload races before giving up for now

std::filesystem::path with_suffix(const std::filesystem::path& vault, const char* suffix) {
    std::filesystem::path p = vault;
    p += suffix;
    return p;
}

// The key slots of a vault file (which passwords / recovery keys open it).
std::vector<std::uint8_t> slot_bytes(byte_view file) {
    const auto header = vault_header::parse(file, content_type::vault);
    const auto bytes = header.serialize();
    return std::vector<std::uint8_t>(bytes.begin() + vault_header::FIXED_SIZE, bytes.end());
}

std::optional<std::vector<std::uint8_t>> read_optional(const std::filesystem::path& p) {
    std::error_code ec;
    if (!std::filesystem::exists(p, ec)) return std::nullopt;
    try {
        return file_io::read_file(p);
    } catch (const pbexception&) {
        return std::nullopt;
    }
}

} // namespace

// --- sync_state -----------------------------------------------------------------

std::filesystem::path sync_state::state_path(const std::filesystem::path& vault) {
    return with_suffix(vault, ".sync.json");
}

std::filesystem::path sync_state::base_path(const std::filesystem::path& vault) {
    return with_suffix(vault, ".sync-base");
}

sync_state sync_state::load(const std::filesystem::path& vault) {
    sync_state s;
    try {
        const auto bytes = file_io::read_file(state_path(vault));
        const auto js = nlohmann::json::parse(bytes.begin(), bytes.end());
        if (!js.is_object() || js.value("version", 0) != 1) return s;
        s.provider = js.value("provider", "");
        s.account = js.value("account", "");
        s.remote_rev = js.value("remoteRev", "");
        s.revision = js.value("revision", std::uint64_t{0});
        s.last_sync_at = js.value("lastSyncAt", "");
    } catch (...) {
        return sync_state{};
    }
    return s;
}

void sync_state::save(const std::filesystem::path& vault) const {
    const nlohmann::json js = {{"version", 1},         {"provider", provider}, {"account", account},
                               {"remoteRev", remote_rev}, {"revision", revision},   {"lastSyncAt", last_sync_at}};
    file_io::write_file_atomic(state_path(vault), byte_view(js.dump(2)));
}

void sync_state::clear(const std::filesystem::path& vault) {
    std::error_code ec;
    std::filesystem::remove(state_path(vault), ec);
    std::filesystem::remove(base_path(vault), ec);
}

// --- sync_engine ----------------------------------------------------------------

sync_engine::sync_engine(vault_store& store, std::string device_id, vault_access on_vault)
    : m_store(store), m_device_id(std::move(device_id)), m_on_vault(std::move(on_vault)) {}

void sync_engine::in_vault(const std::function<void()>& job) {
    std::exception_ptr error;
    auto guarded = [&] {
        try {
            job();
        } catch (...) {
            error = std::current_exception();
        }
    };
    if (m_on_vault) m_on_vault(guarded);
    else guarded();
    if (error) std::rethrow_exception(error);
}

sync_report sync_engine::run(cloud_storage& cloud) {
    sync_report report;
    for (int i = 0; i < MAX_ATTEMPTS; ++i) {
        bool retry = false;
        try {
            report = attempt(cloud, retry);
        } catch (const network_exception& e) {
            report = {sync_outcome::offline, {}, false, e.what()};
        } catch (const authentication_exception& e) {
            report = {sync_outcome::not_linked, {}, false, e.what()};
        } catch (const integrity_exception& e) {
            report = {sync_outcome::foreign, {}, false, e.what()};
        } catch (const vault_format_exception& e) {
            report = {sync_outcome::foreign, {}, false, e.what()};
        } catch (const std::exception& e) {
            report = {sync_outcome::failed, {}, false, e.what()};
        }
        if (!retry) return report;
    }
    report = {sync_outcome::failed, {}, false, "the cloud copy kept changing; will try again"};
    return report;
}

sync_report sync_engine::attempt(cloud_storage& cloud, bool& retry) {
    retry = false;
    sync_report report;

    // 1. What we have here.
    bool unlocked = false;
    std::filesystem::path vault;
    std::vector<std::uint8_t> local_bytes;
    std::optional<std::vector<std::uint8_t>> base_bytes;
    sync_state state;
    in_vault([&] {
        unlocked = m_store.is_unlocked();
        if (!unlocked) return;
        vault = m_store.path();
        local_bytes = m_store.file_bytes();
        base_bytes = read_optional(sync_state::base_path(vault));
        state = sync_state::load(vault);
    });
    if (!unlocked) return {sync_outcome::locked, {}, false, {}};

    // Records a version both sides now share as the new base.
    auto commit = [&](const std::vector<std::uint8_t>& file, const std::string& rev) {
        in_vault([&] {
            std::uint64_t revision = 0;
            if (m_store.is_unlocked()) m_store.read_version(file, revision);
            file_io::write_file_atomic(sync_state::base_path(vault), file);
            sync_state s = sync_state::load(vault);
            s.remote_rev = rev;
            s.revision = std::max(revision, s.revision);
            s.last_sync_at = utc_now();
            s.save(vault);
        });
    };

    // 2. The cloud copy (network, outside the vault thread).
    const auto remote = cloud.download();
    if (!remote) {
        // First upload, or the cloud copy was deleted: this vault becomes it.
        try {
            const std::string rev = cloud.upload(local_bytes, "");
            commit(local_bytes, rev);
        } catch (const sync_conflict_exception&) {
            retry = true; // created meanwhile by another device
            return report;
        }
        return {sync_outcome::uploaded, {}, false, {}};
    }

    // 3. Compare and merge (vault thread).
    std::optional<std::vector<std::uint8_t>> to_upload;
    std::string base_rev;
    in_vault([&] {
        if (!m_store.is_unlocked()) {
            report.outcome = sync_outcome::locked;
            return;
        }
        std::uint64_t remote_revision = 0;
        const vault_document remote_doc = m_store.read_version(remote->data, remote_revision); // or throws: foreign
        if (state.revision > 0 && remote_revision < state.revision) {
            report.outcome = sync_outcome::rollback; // an older copy put back: never merge it
            return;
        }
        const auto current = m_store.file_bytes(); // edits may have happened since step 1
        const bool local_unchanged = base_bytes && *base_bytes == current;

        if (remote->rev == state.remote_rev) {
            if (local_unchanged) {
                report.outcome = sync_outcome::up_to_date;
                return;
            }
            to_upload = current;
            base_rev = state.remote_rev;
            report.outcome = sync_outcome::uploaded;
            return;
        }
        if (local_unchanged) {
            report.password_changed = slot_bytes(current) != slot_bytes(remote->data);
            m_store.adopt_version(remote->data);
            report.outcome = sync_outcome::downloaded;
            return;
        }

        // Both sides changed: three-way merge.
        vault_document base_doc;
        std::optional<std::vector<std::uint8_t>> base_slots;
        if (base_bytes) {
            try {
                std::uint64_t ignored = 0;
                base_doc = m_store.read_version(*base_bytes, ignored);
                base_slots = slot_bytes(*base_bytes);
            } catch (const pbexception&) {
                base_doc = vault_document{}; // unreadable base: merge as if none
            }
        }
        auto result = merge_documents(base_doc, m_store.document(), remote_doc, m_device_id, utc_now());
        // Key slots: keep this device's only when only this device changed
        // them (e.g. the master password was changed here); otherwise the
        // cloud's, so a password changed elsewhere reaches this device.
        const auto local_slots = slot_bytes(current);
        const auto remote_slots = slot_bytes(remote->data);
        const bool keep_local = base_slots && local_slots != *base_slots && remote_slots == *base_slots;
        report.password_changed = !keep_local && local_slots != remote_slots;
        m_store.apply_merge(std::move(result.document),
                            keep_local ? std::nullopt : std::optional<std::vector<std::uint8_t>>(remote->data),
                            remote_revision);
        report.stats = result.stats;
        to_upload = m_store.file_bytes();
        base_rev = remote->rev;
        report.outcome = sync_outcome::merged;
    });
    if (report.outcome == sync_outcome::downloaded) {
        commit(remote->data, remote->rev);
        return report;
    }
    if (!to_upload) return report; // up to date, locked or rollback

    // 4. Send (network), conditional on the revision we merged with.
    try {
        const std::string rev = cloud.upload(*to_upload, base_rev);
        commit(*to_upload, rev);
    } catch (const sync_conflict_exception&) {
        retry = true; // another device saved meanwhile: merge again
    }
    return report;
}

bool sync_engine::fetch_initial(vault_store& store, cloud_storage& cloud, sync_state state) {
    const auto remote = cloud.download();
    if (!remote) return false;
    store.install_file(remote->data);
    file_io::write_file_atomic(sync_state::base_path(store.path()), remote->data);
    state.remote_rev = remote->rev;
    state.revision = 0; // learned at the first synchronization, once unlocked
    state.last_sync_at = utc_now();
    state.save(store.path());
    return true;
}

} // namespace pb::sync
