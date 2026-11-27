// Three-way merge of vault contents (spec §6.6).
#include "models/entry_ops.h"
#include "models/pbexceptions.h"
#include "sync/merge.h"

#include <gtest/gtest.h>

#include <string>

using namespace pb;
using pb::sync::merge_documents;

namespace {

const std::string kHere = "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c";
const std::string kThere = "9b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c";
const std::string kT0 = "2026-11-18T10:00:00.000Z";
const std::string kT1 = "2026-11-18T11:00:00.000Z";
const std::string kT2 = "2026-11-18T12:00:00.000Z";
const std::string kMerge = "2026-11-18T13:00:00.000Z";

entry_fields fields(const char* title, const char* password) {
    entry_fields f;
    f.title = title;
    f.username = "alice";
    f.password = password;
    f.urls = {"https://example.com"};
    return f;
}

entry_fields fields_of(const vault_entry& e) {
    entry_fields f;
    f.title = e.title;
    f.username = e.username;
    f.password = e.password;
    f.urls = e.urls;
    f.application = e.application;
    f.notes = e.notes;
    f.tags = e.tags;
    f.favorite = e.favorite;
    return f;
}

// A base with two entries, copied to both devices.
struct three_copies {
    vault_document base;
    std::string bank, mail;
    three_copies() {
        bank = add_entry(base, fields("Bank", "bank-1"), kHere, kT0);
        mail = add_entry(base, fields("Mail", "mail-1"), kHere, kT0);
    }
};

const vault_entry& entry(const vault_document& doc, const std::string& id) {
    const auto* e = doc.find(id);
    if (!e) throw std::runtime_error("missing entry " + id);
    return *e;
}

void edit(vault_document& doc, const std::string& id, const std::string& device, const std::string& when,
          const std::function<void(entry_fields&)>& change) {
    entry_fields f = fields_of(entry(doc, id));
    change(f);
    update_entry(doc, id, std::move(f), device, when);
}

} // namespace

TEST(Merge, NothingChanged) {
    three_copies c;
    const auto r = merge_documents(c.base, c.base, c.base, kHere, kMerge);
    EXPECT_EQ(r.document.entries.size(), 2u);
    EXPECT_EQ(r.stats.local_changes + r.stats.remote_changes + r.stats.new_conflicts, 0u);
}

TEST(Merge, DifferentEntriesMergeAutomatically) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    edit(local, c.bank, kHere, kT1, [](entry_fields& f) { f.password = "bank-2"; });
    edit(remote, c.mail, kThere, kT2, [](entry_fields& f) { f.password = "mail-2"; });
    const auto added = add_entry(remote, fields("Shop", "shop-1"), kThere, kT2);

    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    EXPECT_EQ(entry(r.document, c.bank).password, "bank-2");
    EXPECT_EQ(entry(r.document, c.mail).password, "mail-2");
    EXPECT_EQ(entry(r.document, added).title, "Shop");
    EXPECT_EQ(r.stats.new_conflicts, 0u);
    EXPECT_EQ(r.stats.remote_changes, 2u);
    EXPECT_EQ(r.stats.local_changes, 1u);
    EXPECT_NO_THROW(r.document.validate());
}

TEST(Merge, DifferentFieldsOfOneEntry) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    edit(local, c.bank, kHere, kT1, [](entry_fields& f) { f.notes = "agency 0001"; });
    edit(remote, c.bank, kThere, kT2, [](entry_fields& f) { f.password = "bank-2"; f.tags = {"money"}; });

    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    const auto& e = entry(r.document, c.bank);
    EXPECT_EQ(e.notes, "agency 0001");
    EXPECT_EQ(e.password, "bank-2");
    ASSERT_EQ(e.tags.size(), 1u);
    EXPECT_TRUE(e.conflicts.empty());
    EXPECT_EQ(e.revision, 3u) << "above both sides";
    EXPECT_EQ(e.updated_at, kMerge);
    EXPECT_EQ(e.device_id, kHere);
}

TEST(Merge, SameFieldKeepsBothValues) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    edit(local, c.bank, kHere, kT1, [](entry_fields& f) { f.password = "changed-here"; });
    edit(remote, c.bank, kThere, kT2, [](entry_fields& f) { f.password = "changed-there"; });

    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    const auto& e = entry(r.document, c.bank);
    EXPECT_EQ(e.password, "changed-here") << "this device's value stays";
    ASSERT_EQ(e.conflicts.size(), 1u);
    EXPECT_EQ(e.conflicts[0].field, "password");
    EXPECT_EQ(e.conflicts[0].value, "changed-there") << "the other one is never lost";
    EXPECT_EQ(e.conflicts[0].device_id, kThere);
    EXPECT_EQ(e.conflicts[0].detected_at, kMerge);
    EXPECT_EQ(r.stats.new_conflicts, 1u);

    // Survives a save and a reload.
    const auto reloaded = vault_document::from_json(view(r.document.to_json()));
    EXPECT_EQ(entry(reloaded, c.bank).conflicts[0].value, "changed-there");

    // The other device merges the same way round: nothing is duplicated.
    const auto back = merge_documents(c.base, remote, r.document, kThere, kMerge);
    const auto& there = entry(back.document, c.bank);
    EXPECT_EQ(there.password, "changed-there");
    ASSERT_EQ(there.conflicts.size(), 1u);
    EXPECT_EQ(there.conflicts[0].value, "changed-here");
}

TEST(Merge, ResolvedConflictsStayResolved) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    edit(local, c.bank, kHere, kT1, [](entry_fields& f) { f.password = "a"; });
    edit(remote, c.bank, kThere, kT2, [](entry_fields& f) { f.password = "b"; });
    const vault_document synced = merge_documents(c.base, local, remote, kHere, kMerge).document;

    // Resolved here (picked "b"); the other device still has the old copy.
    vault_document resolved = synced;
    for (auto& e : resolved.entries) {
        if (e.id == c.bank) {
            e.password = "b";
            e.conflicts.clear();
            e.revision++;
        }
    }
    const auto r = merge_documents(synced, resolved, synced, kHere, kMerge);
    EXPECT_TRUE(entry(r.document, c.bank).conflicts.empty());
    EXPECT_EQ(entry(r.document, c.bank).password, "b");
}

TEST(Merge, DeletionsAndEdits) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    delete_entry(remote, c.mail, kThere, kT2);   // deleted there, untouched here
    delete_entry(local, c.bank, kHere, kT1);     // deleted here...
    edit(remote, c.bank, kThere, kT2, [](entry_fields& f) { f.password = "bank-2"; }); // ...edited there

    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    EXPECT_EQ(r.document.find(c.mail), nullptr);
    ASSERT_EQ(r.document.tombstones.size(), 1u);
    EXPECT_EQ(r.document.tombstones[0].id, c.mail);
    ASSERT_NE(r.document.find(c.bank), nullptr) << "an edit is never thrown away by a deletion";
    EXPECT_EQ(entry(r.document, c.bank).password, "bank-2");
    EXPECT_NO_THROW(r.document.validate());
}

TEST(Merge, DeletedOnBothSides) {
    three_copies c;
    vault_document local = c.base, remote = c.base;
    delete_entry(local, c.bank, kHere, kT1);
    delete_entry(remote, c.bank, kThere, kT2);
    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    EXPECT_EQ(r.document.find(c.bank), nullptr);
    ASSERT_EQ(r.document.tombstones.size(), 1u);
    EXPECT_NO_THROW(r.document.validate());
}

TEST(Merge, WithoutACommonBase) {
    // The same vault edited on two devices that never synchronized before.
    three_copies c;
    vault_document local = c.base, remote = c.base;
    edit(remote, c.bank, kThere, kT2, [](entry_fields& f) { f.password = "bank-2"; });
    const auto r = merge_documents(vault_document{}, local, remote, kHere, kMerge);
    const auto& e = entry(r.document, c.bank);
    EXPECT_EQ(e.password, "bank-1");
    ASSERT_EQ(e.conflicts.size(), 1u) << "without a base, a difference is a conflict";
    EXPECT_EQ(e.conflicts[0].value, "bank-2");
    EXPECT_TRUE(entry(r.document, c.mail).conflicts.empty());
}

TEST(Merge, Preferences) {
    three_copies c;
    c.base.preferences = {{"autoLockMinutes", 5}, {"clipboardClearSeconds", 30}};
    vault_document local = c.base, remote = c.base;
    local.preferences["autoLockMinutes"] = 10;
    remote.preferences["clipboardClearSeconds"] = 45;
    const auto r = merge_documents(c.base, local, remote, kHere, kMerge);
    EXPECT_EQ(r.document.preferences["autoLockMinutes"], 10);
    EXPECT_EQ(r.document.preferences["clipboardClearSeconds"], 45);
}

TEST(EntryConflicts, ValidatedOnLoad) {
    vault_document doc;
    const auto id = add_entry(doc, fields("Bank", "x"), kHere, kT0);
    doc.entries[0].conflicts.push_back({"password", "y", kThere, kT1});
    EXPECT_NO_THROW(doc.validate());
    doc.entries[0].conflicts.push_back({"color", "red", kThere, kT1});
    EXPECT_THROW(doc.validate(), vault_format_exception);
    doc.entries[0].conflicts.back() = {"favorite", "yes", kThere, kT1};
    EXPECT_THROW(doc.validate(), vault_format_exception) << "favorite must be a boolean";
    (void)id;
}
