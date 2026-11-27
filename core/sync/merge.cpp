#include "sync/merge.h"

#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace pb::sync {

namespace {

using json = secure_json;

const vault_entry* find_entry(const vault_document& doc, const std::string& id) {
    for (const auto& e : doc.entries) {
        if (e.id == id) return &e;
    }
    return nullptr;
}

const tombstone* find_tombstone(const vault_document& doc, const std::string& id) {
    for (const auto& t : doc.tombstones) {
        if (t.id == id) return &t;
    }
    return nullptr;
}

// Conflicts as a set keyed by field and value (who and when do not matter).
using conflict_key = std::pair<std::string, std::string>;
conflict_key key_of(const entry_conflict& c) {
    const secure_string dumped = c.value.dump();
    return {c.field, std::string(dumped.data(), dumped.size())};
}

// Three-way merge of the conflict lists: one resolved on either side stays
// resolved, a new one on either side is kept.
std::vector<entry_conflict> merge_conflicts(const vault_entry* base, const vault_entry& local,
                                            const vault_entry& remote) {
    std::set<conflict_key> in_base;
    if (base) {
        for (const auto& c : base->conflicts) in_base.insert(key_of(c));
    }
    std::set<conflict_key> in_local, in_remote;
    for (const auto& c : local.conflicts) in_local.insert(key_of(c));
    for (const auto& c : remote.conflicts) in_remote.insert(key_of(c));

    std::vector<entry_conflict> out;
    std::set<conflict_key> taken;
    auto keep = [&](const entry_conflict& c, bool other_side_has) {
        const auto k = key_of(c);
        if (taken.count(k)) return;
        if (in_base.count(k) && !other_side_has) return; // resolved on the other side
        taken.insert(k);
        out.push_back(c);
    };
    for (const auto& c : local.conflicts) keep(c, in_remote.count(key_of(c)) > 0);
    for (const auto& c : remote.conflicts) keep(c, in_local.count(key_of(c)) > 0);
    return out;
}

void add_conflict(vault_entry& e, entry_conflict c, std::size_t& counter) {
    const auto exists = std::find(e.conflicts.begin(), e.conflicts.end(), c) != e.conflicts.end();
    // The kept value cannot conflict with itself.
    if (exists || entry_field(e, c.field) == c.value) return;
    if (e.conflicts.size() >= vault_entry::MAX_CONFLICTS) e.conflicts.erase(e.conflicts.begin());
    e.conflicts.push_back(std::move(c));
    ++counter;
}

// Both sides changed the entry: merge field by field.
vault_entry merge_entry(const vault_entry* base, const vault_entry& local, const vault_entry& remote,
                        std::string_view device_id, std::string_view now, std::size_t& new_conflicts) {
    vault_entry out = local;
    std::vector<entry_conflict> pending;
    for (const char* field : ENTRY_FIELDS) {
        const json l = entry_field(local, field);
        const json r = entry_field(remote, field);
        if (l == r) continue;
        const json b = base ? entry_field(*base, field) : json();
        if (base && l == b) {
            set_entry_field(out, field, r); // only the remote side changed it
        } else if (base && r == b) {
            // only this device changed it: keep
        } else {
            pending.push_back({field, r, remote.device_id, std::string(now)});
        }
    }
    if (local.extra != remote.extra && base && local.extra == base->extra) out.extra = remote.extra;
    out.conflicts = merge_conflicts(base, local, remote);
    // A value the entry now has is no longer an alternative to it.
    out.conflicts.erase(std::remove_if(out.conflicts.begin(), out.conflicts.end(),
                                       [&](const entry_conflict& c) { return entry_field(out, c.field) == c.value; }),
                        out.conflicts.end());
    for (auto& c : pending) add_conflict(out, std::move(c), new_conflicts);
    out.created_at = std::min(local.created_at, remote.created_at);
    out.revision = std::max(local.revision, remote.revision) + 1;
    out.updated_at = std::string(now);
    out.device_id = std::string(device_id);
    return out;
}

// Key by key, for the preferences and the document's unknown fields.
json merge_objects(const json& base, const json& local, const json& remote) {
    if (local == remote) return local;
    if (local == base) return remote;
    if (remote == base) return local;
    if (!local.is_object() || !remote.is_object()) return local;
    json out = json::object();
    std::set<secure_string> keys; // object keys are secure strings in secure_json
    for (auto it = local.begin(); it != local.end(); ++it) keys.insert(it.key());
    for (auto it = remote.begin(); it != remote.end(); ++it) keys.insert(it.key());
    auto get = [](const json& obj, const secure_string& k) {
        if (!obj.is_object()) return json();
        const auto it = obj.find(k);
        return it == obj.end() ? json() : *it;
    };
    for (const auto& k : keys) {
        const json l = get(local, k), r = get(remote, k), b = get(base, k);
        const json v = (l == r || r == b) ? l : (l == b ? r : l);
        if (!v.is_null()) out[k] = v;
    }
    return out;
}

} // namespace

bool same_content(const vault_entry& a, const vault_entry& b) {
    for (const char* field : ENTRY_FIELDS) {
        if (entry_field(a, field) != entry_field(b, field)) return false;
    }
    if (a.extra != b.extra || a.conflicts.size() != b.conflicts.size()) return false;
    for (std::size_t i = 0; i < a.conflicts.size(); ++i) {
        if (!(a.conflicts[i] == b.conflicts[i])) return false;
    }
    return true;
}

merge_result merge_documents(const vault_document& base, const vault_document& local,
                             const vault_document& remote, std::string_view device_id,
                             std::string_view now) {
    merge_result result;
    vault_document& out = result.document;
    out.preferences = merge_objects(base.preferences, local.preferences, remote.preferences);
    out.extra = merge_objects(base.extra, local.extra, remote.extra);

    // Every id seen anywhere, in a stable order: local first, then remote.
    std::vector<std::string> ids;
    std::set<std::string> seen;
    auto note = [&](const std::string& id) {
        if (seen.insert(id).second) ids.push_back(id);
    };
    for (const auto& e : local.entries) note(e.id);
    for (const auto& e : remote.entries) note(e.id);
    for (const auto& t : local.tombstones) note(t.id);
    for (const auto& t : remote.tombstones) note(t.id);

    std::map<std::string, tombstone> deleted; // ids that end up deleted
    auto add_tombstone = [&](const tombstone* t) {
        if (!t) return;
        auto [it, inserted] = deleted.emplace(t->id, *t);
        if (!inserted && t->revision > it->second.revision) it->second = *t;
    };

    for (const auto& id : ids) {
        const vault_entry* b = find_entry(base, id);
        const vault_entry* l = find_entry(local, id);
        const vault_entry* r = find_entry(remote, id);
        const tombstone* lt = find_tombstone(local, id);
        const tombstone* rt = find_tombstone(remote, id);
        const bool local_changed = l ? !(b && same_content(*l, *b)) : (b != nullptr || lt != nullptr);
        const bool remote_changed = r ? !(b && same_content(*r, *b)) : (b != nullptr || rt != nullptr);

        if (l && r) {
            if (same_content(*l, *r)) {
                out.entries.push_back(l->revision >= r->revision ? *l : *r);
            } else if (!remote_changed) {
                out.entries.push_back(*l);
                ++result.stats.local_changes;
            } else if (!local_changed) {
                out.entries.push_back(*r);
                ++result.stats.remote_changes;
            } else {
                out.entries.push_back(merge_entry(b, *l, *r, device_id, now, result.stats.new_conflicts));
                ++result.stats.local_changes;
                ++result.stats.remote_changes;
            }
        } else if (l) {
            // Gone remotely. Deleted there and untouched here: delete. Edited
            // here (or no tombstone at all): keep it.
            if (rt && b && same_content(*l, *b)) {
                add_tombstone(rt);
                ++result.stats.remote_changes;
            } else {
                out.entries.push_back(*l);
                if (local_changed) ++result.stats.local_changes;
            }
        } else if (r) {
            if (lt && b && same_content(*r, *b)) {
                add_tombstone(lt);
                ++result.stats.local_changes;
            } else {
                out.entries.push_back(*r);
                if (remote_changed) ++result.stats.remote_changes;
            }
        } else {
            add_tombstone(lt);
            add_tombstone(rt);
        }
    }
    for (auto& [id, t] : deleted) out.tombstones.push_back(std::move(t));
    return result;
}

} // namespace pb::sync
