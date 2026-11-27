#ifndef PB_SYNC_MERGE_H_
#define PB_SYNC_MERGE_H_

#include "models/vault_document.h"

#include <cstddef>
#include <string_view>

// Three-way merge of vault contents (spec §6.6): the last synchronized
// version (base), this device's version (local) and the cloud's (remote).
//
//  * Entries changed on one side only take that side's version.
//  * Entries changed on both sides are merged field by field. A field
//    changed to different values on both sides keeps the local value and
//    records the remote one as an entry_conflict, so no password is ever
//    silently lost; the user picks one later.
//  * A deletion wins only over an entry the other side did not change; an
//    entry edited on one side and deleted on the other is kept.
//  * Tombstones are united; preferences merge key by key (local wins a tie).
namespace pb::sync {

struct merge_stats {
    std::size_t remote_changes = 0; // entries added, changed or deleted by the remote side
    std::size_t local_changes = 0;  // same, by this device
    std::size_t new_conflicts = 0;  // conflicting fields recorded by this merge
};

struct merge_result {
    vault_document document;
    merge_stats stats;
};

// `device_id` and `now` stamp the entries this merge combines.
merge_result merge_documents(const vault_document& base, const vault_document& local,
                             const vault_document& remote, std::string_view device_id,
                             std::string_view now);

// Same fields, extra fields and conflicts (metadata ignored).
bool same_content(const vault_entry& a, const vault_entry& b);

} // namespace pb::sync

#endif // PB_SYNC_MERGE_H_
