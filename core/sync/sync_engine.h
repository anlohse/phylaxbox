#ifndef PB_SYNC_ENGINE_H_
#define PB_SYNC_ENGINE_H_

#include "storage/vault_store.h"
#include "sync/cloud_storage.h"
#include "sync/merge.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>

// Synchronization of the local vault with a cloud copy (spec §6.5 – §6.7).
namespace pb::sync {

// What this device knows about the cloud copy, next to the vault file
// ("<vault>.sync.json"; not secret). The last synchronized version itself,
// the base of three-way merges, is kept encrypted as "<vault>.sync-base".
struct sync_state {
    std::string provider;       // "dropbox"; empty: not connected
    std::string account;        // shown to the user ("alice@example.com")
    std::string remote_rev;     // provider revision of the last synchronized file
    std::uint64_t revision = 0; // vault revision of that file (anti-rollback, §12.1)
    std::string last_sync_at;   // RFC 3339 UTC

    static std::filesystem::path state_path(const std::filesystem::path& vault);
    static std::filesystem::path base_path(const std::filesystem::path& vault);
    // Missing or unreadable: an empty state.
    static sync_state load(const std::filesystem::path& vault);
    void save(const std::filesystem::path& vault) const;
    // Forgets the connection and the base (the vault itself is untouched).
    static void clear(const std::filesystem::path& vault);
};

enum class sync_outcome {
    up_to_date, // nothing to do
    uploaded,   // local changes sent
    downloaded, // the cloud copy replaced an unchanged local vault
    merged,     // both had changes: merged, saved and sent
    locked,     // the vault is locked: nothing can be done
    offline,    // no connection: try again later
    not_linked, // the cloud account must be connected again
    rollback,   // the cloud copy is older than the last one seen: refused
    foreign,    // the cloud file is not this vault, or is damaged: refused
    failed,     // anything else (see message)
};

struct sync_report {
    sync_outcome outcome = sync_outcome::failed;
    merge_stats stats;
    bool password_changed = false; // the master password now is the other device's
    std::string message;           // technical detail for failed (no secrets)
};

class sync_engine {
public:
    // Runs `job` where the vault may be touched (the app's vault worker
    // thread); network calls happen outside it. Tests run jobs inline.
    using vault_access = std::function<void(const std::function<void()>& job)>;

    sync_engine(vault_store& store, std::string device_id, vault_access on_vault = {});

    // One synchronization pass. Never throws.
    sync_report run(cloud_storage& cloud);

    // New device: puts the cloud copy where no local vault exists yet, and
    // remembers it as the synchronized base. Returns false if the cloud has
    // no vault. Throws on network / provider errors, pbexception(VAULT_EXISTS).
    static bool fetch_initial(vault_store& store, cloud_storage& cloud, sync_state state);

private:
    sync_report attempt(cloud_storage& cloud, bool& retry);
    void in_vault(const std::function<void()>& job);

    vault_store& m_store;
    std::string m_device_id;
    vault_access m_on_vault;
};

} // namespace pb::sync

#endif // PB_SYNC_ENGINE_H_
