// Google Drive client against an in-memory Drive: OAuth, the visible
// "PhylaxBox" folder, revision checks, and the recovery from uploads that
// raced (Drive has no conditional upload).
#include "fake_google_drive.h"
#include "fake_transport.h"
#include "models/entry_ops.h"
#include "models/pbexceptions.h"
#include "sync/google_drive.h"
#include "sync/sync_engine.h"
#include "test_helpers.h"

#include <gtest/gtest.h>

#include <string>

using namespace pb;
using pb::sync::google::drive_storage;
using pb_test::fake_google_drive;

namespace {

const std::string kClient = "client.apps.googleusercontent.com";

// A connected client (the refresh token comes from a real code exchange).
std::string connect(fake_google_drive& drive) {
    const auto pkce = sync::dropbox::pkce_pair::generate();
    return sync::google::exchange_code(drive, kClient, "secret", "auth-code", pkce.verifier, "http://127.0.0.1:1/cb")
        .refresh_token;
}

byte_view bytes(const std::string& s) { return byte_view(s); }

} // namespace

TEST(GoogleDrive, AuthorizeUrlAsksForTheFileScopeOnly) {
    const auto pkce = sync::dropbox::pkce_pair::generate();
    const std::string url = sync::google::build_authorize_url(kClient, "http://127.0.0.1:5000/cb", pkce, "st");
    const auto q = pb_test::parse_form(url.substr(url.find('?') + 1));
    EXPECT_EQ(q.at("scope"), "https://www.googleapis.com/auth/drive.file");
    EXPECT_EQ(q.at("code_challenge"), pkce.challenge);
    EXPECT_EQ(q.at("code_challenge_method"), "S256");
    EXPECT_EQ(q.at("access_type"), "offline");
    EXPECT_EQ(q.at("redirect_uri"), "http://127.0.0.1:5000/cb");
}

TEST(GoogleDrive, CreateReadAndUpdateInThePhylaxBoxFolder) {
    fake_google_drive drive;
    drive_storage cloud(drive, kClient, "secret", connect(drive));
    EXPECT_FALSE(cloud.download());
    EXPECT_EQ(cloud.account_name(), "alice@gmail.com");

    const std::string rev1 = cloud.upload(bytes("v1"), "");
    const auto files = drive.files();
    ASSERT_EQ(files.size(), 2u); // the folder and the vault
    std::string folder;
    for (const auto& f : files) {
        if (f.mime == "application/vnd.google-apps.folder") folder = f.id;
    }
    for (const auto& f : files) {
        if (f.name == "vault.phylaxbox") {
            EXPECT_EQ(f.parent, folder) << "inside the PhylaxBox folder";
        }
    }
    EXPECT_THROW(cloud.upload(bytes("again"), ""), sync_conflict_exception) << "never two vaults";

    const auto got = cloud.download();
    ASSERT_TRUE(got);
    EXPECT_EQ(std::string(got->data.begin(), got->data.end()), "v1");
    EXPECT_EQ(got->rev, rev1);

    const std::string rev2 = cloud.upload(bytes("v2"), rev1);
    EXPECT_NE(rev2, rev1);
    EXPECT_THROW(cloud.upload(bytes("stale"), rev1), sync_conflict_exception);
    EXPECT_EQ(drive.head_content(), "v2");

    // A second connection reuses the folder.
    cloud.remove();
    EXPECT_FALSE(cloud.download());
    cloud.upload(bytes("v3"), "");
    int folders = 0;
    for (const auto& f : drive.files()) folders += f.mime == "application/vnd.google-apps.folder" && !f.trashed;
    EXPECT_EQ(folders, 1);
}

TEST(GoogleDrive, AnUploadThatRacedIsUndone) {
    fake_google_drive drive;
    drive_storage cloud(drive, kClient, "secret", connect(drive));
    const std::string base = cloud.upload(bytes("base"), "");
    // Another device writes between our check and our upload.
    drive.before_next_update = [&] { drive.write_head("theirs"); };
    EXPECT_THROW(cloud.upload(bytes("ours"), base), sync_conflict_exception);
    EXPECT_EQ(drive.head_content(), "theirs") << "their version is back on top, to be merged";
}

TEST(GoogleDrive, TwoDevicesCreatingAtOnceKeepOneFile) {
    fake_google_drive drive;
    drive_storage cloud(drive, kClient, "secret", connect(drive));
    drive.before_next_create = [&] { drive.create_file_directly("other device"); };
    EXPECT_THROW(cloud.upload(bytes("mine"), ""), sync_conflict_exception);
    int vaults = 0;
    for (const auto& f : drive.files()) vaults += f.name == "vault.phylaxbox" && !f.trashed;
    EXPECT_EQ(vaults, 1);
    EXPECT_EQ(drive.head_content(), "other device");
}

TEST(GoogleDrive, RevokedOrWrongSecret) {
    fake_google_drive drive;
    const std::string refresh = connect(drive);
    drive_storage wrong(drive, kClient, "not-the-secret", refresh);
    EXPECT_THROW(wrong.download(), authentication_exception);

    drive_storage cloud(drive, kClient, "secret", refresh);
    cloud.revoke();
    EXPECT_EQ(drive.revocations, 1);
    drive.revoke_everything();
    drive_storage after(drive, kClient, "secret", refresh);
    try {
        after.download();
        FAIL() << "expected authentication_exception";
    } catch (const authentication_exception& e) {
        EXPECT_EQ(e.errorcode(), ErrorCodes::NOT_LINKED);
    }
}

// The sync engine over Google Drive: two devices editing at the same moment
// lose nothing even without conditional uploads.
TEST(GoogleDrive, TwoDevicesThroughTheEngine) {
    fake_google_drive drive;
    const std::string refresh = connect(drive);
    drive_storage cloud_a(drive, kClient, "secret", refresh);
    drive_storage cloud_b(drive, kClient, "secret", refresh);
    pb_test::temp_dir dir_a, dir_b;
    vault_store a(dir_a.path() / "vault.phylaxbox", pb_test::fast_kdf());
    vault_store b(dir_b.path() / "vault.phylaxbox", pb_test::fast_kdf());
    sync::sync_engine engine_a(a, "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    sync::sync_engine engine_b(b, "0b6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c");
    auto add = [](vault_store& s, const char* title) {
        entry_fields f;
        f.title = title;
        add_entry(s.document(), std::move(f), "0a6e1c1a-3f5d-4a8e-9c2b-7d4e5f6a7b8c", utc_now());
        s.save();
    };
    auto has = [](const vault_store& s, const char* title) {
        for (const auto& e : s.document().entries) {
            if (e.title == title) return true;
        }
        return false;
    };

    a.create("correct horse battery", false);
    add(a, "From A");
    EXPECT_EQ(engine_a.run(cloud_a).outcome, sync::sync_outcome::uploaded);
    ASSERT_TRUE(sync::sync_engine::fetch_initial(b, cloud_b, {"google", "alice@gmail.com", {}, 0, {}}));
    b.unlock("correct horse battery");

    add(a, "A again");
    add(b, "From B");
    // B uploads exactly while A is uploading.
    drive.before_next_update = [&] { EXPECT_EQ(engine_b.run(cloud_b).outcome, sync::sync_outcome::uploaded); };
    EXPECT_EQ(engine_a.run(cloud_a).outcome, sync::sync_outcome::merged);
    EXPECT_TRUE(has(a, "From B"));
    EXPECT_EQ(engine_b.run(cloud_b).outcome, sync::sync_outcome::downloaded);
    EXPECT_TRUE(has(b, "A again")) << "nothing lost on either side";
    EXPECT_TRUE(has(b, "From A"));
}
