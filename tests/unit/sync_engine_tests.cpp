// Synchronization of two devices through one cloud copy (spec §6.5 – §6.7,
// §15.2): the cloud is simulated in memory with the same revision rules as
// Dropbox (conditional uploads, conflicts on a lost race).
#include "models/entry_ops.h"
#include "models/pbexceptions.h"
#include "storage/file_io.h"
#include "sync/sync_engine.h"
#include "test_helpers.h"

#include <gtest/gtest.h>

#include <functional>
#include <optional>
#include <string>

using namespace pb;
using namespace pb::sync;
using pb_test::fast_kdf;
using pb_test::temp_dir;

namespace {

const std::string kPassword = "correct horse battery";
const std::string kDeviceA = "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c";
const std::string kDeviceB = "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c";

class fake_cloud : public cloud_storage {
public:
    std::optional<remote_file> file;
    bool offline = false;
    std::function<void()> before_next_upload; // simulates another device winning a race
    int uploads = 0;

    std::optional<remote_file> download() override {
        if (offline) throw network_exception("offline");
        return file;
    }
    std::string upload(byte_view data, const std::string& base_rev) override {
        if (offline) throw network_exception("offline");
        if (before_next_upload) {
            auto f = std::move(before_next_upload);
            before_next_upload = nullptr;
            f();
        }
        if (base_rev != (file ? file->rev : std::string())) throw sync_conflict_exception("stale revision");
        file = remote_file{std::vector<std::uint8_t>(data.data, data.data + data.size), "rev" + std::to_string(++m_next)};
        ++uploads;
        return file->rev;
    }
    void remove() override { file.reset(); }

private:
    int m_next = 0;
};

struct device {
    temp_dir dir;
    vault_store store{dir.path() / "vault.phylaxbox", fast_kdf()};
    std::string id;
    sync_engine engine{store, id};

    explicit device(std::string device_id) : id(std::move(device_id)), engine(store, id) {}

    std::string add(const char* title, const char* password) {
        entry_fields f;
        f.title = title;
        f.username = "alice";
        f.password = password;
        const auto entry_id = add_entry(store.document(), std::move(f), id, utc_now());
        store.save();
        return entry_id;
    }
    void set_password(const std::string& entry_id, const char* password) {
        const vault_entry& e = *store.document().find(entry_id);
        entry_fields f;
        f.title = e.title;
        f.username = e.username;
        f.password = password;
        f.urls = e.urls;
        update_entry(store.document(), entry_id, std::move(f), id, utc_now());
        store.save();
    }
    const vault_entry* find_title(const char* title) const {
        for (const auto& e : store.document().entries) {
            if (e.title == title) return &e;
        }
        return nullptr;
    }
    sync_outcome sync(fake_cloud& cloud) { return engine.run(cloud).outcome; }
};

// Device A with a vault in the cloud, device B joined from the cloud.
struct two_devices {
    fake_cloud cloud;
    device a{kDeviceA};
    device b{kDeviceB};
    std::string bank;

    two_devices() {
        a.store.create(kPassword, false);
        bank = a.add("Bank", "bank-1");
        EXPECT_EQ(a.sync(cloud), sync_outcome::uploaded);
        EXPECT_TRUE(sync_engine::fetch_initial(b.store, cloud, sync_state{"dropbox", "alice", {}, 0, {}}));
        b.store.unlock(kPassword);
    }
};

} // namespace

TEST(SyncEngine, FirstUploadThenUpToDate) {
    fake_cloud cloud;
    device a{kDeviceA};
    a.store.create(kPassword, false);
    a.add("Bank", "bank-1");
    EXPECT_EQ(a.sync(cloud), sync_outcome::uploaded);
    ASSERT_TRUE(cloud.file);
    EXPECT_EQ(cloud.file->data, a.store.file_bytes()) << "only the encrypted file is uploaded";
    const auto state = sync_state::load(a.store.path());
    EXPECT_EQ(state.remote_rev, cloud.file->rev);
    EXPECT_GT(state.revision, 0u);
    EXPECT_EQ(a.sync(cloud), sync_outcome::up_to_date);
    EXPECT_EQ(cloud.uploads, 1);
}

TEST(SyncEngine, ANewDeviceJoins) {
    two_devices t;
    ASSERT_NE(t.b.find_title("Bank"), nullptr);
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::up_to_date);
    EXPECT_EQ(sync_state::load(t.b.store.path()).account, "alice");
    EXPECT_THROW(sync_engine::fetch_initial(t.b.store, t.cloud, {}), pbexception) << "never over an existing vault";
}

TEST(SyncEngine, ChangesFlowBothWays) {
    two_devices t;
    t.a.add("Mail", "mail-1");
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded);
    t.b.add("Shop", "shop-1");
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::merged);
    EXPECT_NE(t.b.find_title("Mail"), nullptr);
    EXPECT_NE(t.b.find_title("Shop"), nullptr);
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::downloaded) << "nothing changed on A: it takes the cloud copy";
    EXPECT_NE(t.a.find_title("Shop"), nullptr);
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::up_to_date);
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::up_to_date);
}

TEST(SyncEngine, ConflictingPasswordsAreBothKept) {
    two_devices t;
    t.a.set_password(t.bank, "changed-on-a");
    t.b.set_password(t.bank, "changed-on-b");
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded);
    const auto report = t.b.engine.run(t.cloud);
    EXPECT_EQ(report.outcome, sync_outcome::merged);
    EXPECT_EQ(report.stats.new_conflicts, 1u);
    const auto* on_b = t.b.store.document().find(t.bank);
    EXPECT_EQ(on_b->password, "changed-on-b");
    ASSERT_EQ(on_b->conflicts.size(), 1u);
    EXPECT_EQ(on_b->conflicts[0].value, "changed-on-a");

    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::downloaded);
    const auto* on_a = t.a.store.document().find(t.bank);
    EXPECT_EQ(on_a->password, "changed-on-b") << "both devices end with the same vault";
    ASSERT_EQ(on_a->conflicts.size(), 1u);
}

TEST(SyncEngine, AMasterPasswordChangeReachesOtherDevices) {
    two_devices t;
    t.a.store.change_password("a brand new master password");
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded);
    const auto report = t.b.engine.run(t.cloud);
    EXPECT_EQ(report.outcome, sync_outcome::downloaded);
    EXPECT_TRUE(report.password_changed);
    t.b.store.lock();
    EXPECT_THROW(t.b.store.unlock(kPassword), wrong_password_exception);
    EXPECT_NO_THROW(t.b.store.unlock("a brand new master password"));
}

TEST(SyncEngine, PasswordChangedHereWhileTheCloudChanged) {
    two_devices t;
    t.b.add("Shop", "shop-1");
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::uploaded);
    t.a.store.change_password("a brand new master password");
    const auto report = t.a.engine.run(t.cloud);
    EXPECT_EQ(report.outcome, sync_outcome::merged);
    EXPECT_FALSE(report.password_changed) << "A keeps its own new password";
    EXPECT_NE(t.a.find_title("Shop"), nullptr);
    EXPECT_TRUE(t.b.engine.run(t.cloud).password_changed);
    t.b.store.lock();
    EXPECT_NO_THROW(t.b.store.unlock("a brand new master password"));
}

TEST(SyncEngine, AnOlderCloudCopyIsRefused) {
    two_devices t;
    const auto old_copy = *t.cloud.file;
    t.a.add("Mail", "mail-1");
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded);
    // Someone puts the old file back (a new provider revision, old content).
    t.cloud.file = remote_file{old_copy.data, "rev-restored"};
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::rollback);
    EXPECT_NE(t.a.find_title("Mail"), nullptr) << "nothing was merged";
    EXPECT_EQ(t.cloud.file->rev, "rev-restored") << "nothing was uploaded either";
}

TEST(SyncEngine, AnotherVaultInTheCloudIsRefused) {
    fake_cloud cloud;
    device a{kDeviceA}, other{kDeviceB};
    a.store.create(kPassword, false);
    other.store.create(kPassword, false);
    EXPECT_EQ(other.sync(cloud), sync_outcome::uploaded);
    a.add("Bank", "bank-1");
    EXPECT_EQ(a.sync(cloud), sync_outcome::foreign);
    EXPECT_EQ(cloud.uploads, 1);
}

TEST(SyncEngine, OfflineAndLocked) {
    two_devices t;
    t.a.add("Mail", "mail-1");
    t.cloud.offline = true;
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::offline);
    t.cloud.offline = false;
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded) << "changes made offline go up later";
    t.a.store.lock();
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::locked);
}

TEST(SyncEngine, ALostRaceIsMergedAgain) {
    two_devices t;
    t.a.add("Mail", "mail-1");
    // While A uploads, B gets its own change in first.
    t.cloud.before_next_upload = [&] {
        t.b.add("Shop", "shop-1");
        EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::uploaded);
    };
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::merged);
    EXPECT_NE(t.a.find_title("Shop"), nullptr);
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::downloaded);
    EXPECT_NE(t.b.find_title("Mail"), nullptr);
}

TEST(SyncEngine, DeletionsReachOtherDevices) {
    two_devices t;
    delete_entry(t.a.store.document(), t.bank, kDeviceA, utc_now());
    t.a.store.save();
    EXPECT_EQ(t.a.sync(t.cloud), sync_outcome::uploaded);
    EXPECT_EQ(t.b.sync(t.cloud), sync_outcome::downloaded);
    EXPECT_EQ(t.b.store.document().find(t.bank), nullptr);
}
