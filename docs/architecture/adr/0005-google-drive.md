# ADR 0005: Google Drive

Status: accepted · 2026-11-27

Context: spec §6.1 and §6.4. Synchronization itself is described in
[ADR 0004](0004-cloud-sync.md); only the Drive provider is new.

## 1. Where the vault lives: a visible folder, `drive.file` scope

**Decision** (chosen by the project owner)

* The vault is `PhylaxBox/vault.phylaxbox` in the user's Drive, created by the app.
* The only scope is `https://www.googleapis.com/auth/drive.file`: the app sees only the
  files it created and nothing else in the account.

**Rejected:** the hidden `appDataFolder`. It is invisible to the user, who could not
download or back up the file.

**Consequences**

* The user can see, download and back up the encrypted file.
* A second computer finds the file by name. It authorizes the same OAuth client, so
  `drive.file` covers the file.
* If the user moves or renames the file, the app no longer finds it and offers to
  create a new one.

## 2. The client secret

**Context**

* Google's OAuth for desktop ("installed") apps uses PKCE and a loopback redirect, but
  the token endpoint still requires the client secret of the "Desktop app" client.
* Google documents that, for installed apps, this value is not treated as a secret.
* Spec §6.3 says "no embedded client secrets".

**Decision** (accepted by the project owner)

* Embed the client secret as Google's model requires.
* It comes from the build: CMake `PB_GOOGLE_CLIENT_SECRET`, filled from the repository
  secret `GOOGLE_CLIENT_SECRET` in CI. This keeps it out of the source tree.

**Consequences**

* The secret protects nothing in a desktop app. Security comes from three things:
  * PKCE;
  * the loopback redirect, on any free port, as Google allows for desktop clients;
  * the user's consent.
* Anyone could extract it and build an app that presents itself as PhylaxBox. That app
  would still need the user's consent, and with this scope it could only reach files it
  created itself.
* The spec's rule stands for confidential secrets. This ADR records the exception.

## 3. No conditional upload: check, then verify with the revision history

**Context**

* Dropbox uploads can be made conditional on a revision.
* Drive API v3 offers no documented equivalent (`If-Match`). Two devices uploading at
  the same moment could silently replace each other's version.

**Decision** (`core/sync/google_drive.cpp`)

1. Before uploading, read the file's current head revision with `files.get`. The listing
   is not used for this: it is eventually consistent and was seen returning an older
   head right after an upload. If the head is not the revision the merge started from,
   report a conflict; the engine merges again.
2. Upload with a media `PATCH`.
3. List the file's revisions. If the revision just before ours is not the one we started
   from, another device uploaded in between and our upload replaced it. In that case:
   * put that device's version back on top (it is still in the history);
   * report a conflict, so the engine merges it with ours.
4. Downloads read the head revision by id. The content then always matches the revision
   the engine records.
5. File creation has the same race: after creating the file, list again. If two files
   exist, the oldest one wins, and ours is deleted before reporting a conflict.

**Consequence:** the window between the check and the upload is closed after the fact,
and no version is lost.

## 4. Disconnecting does not revoke the other computers

**Context:** revoking a Google refresh token revokes the whole grant, for every
computer of that account. Dropbox revokes only that token. This came up in the test
against the real Drive.

**Decision**

* On Google, "Disconnect" forgets the token on this computer only.
* Revocation happens only when the user also deletes the cloud copy. Every computer
  stops synchronizing in that case anyway.
* The confirmation says that access can be removed from all computers in the Google
  account's security settings.

## 5. OAuth consent screen status

* While the Google Cloud project's consent screen is in "Testing":
  * only listed test users can connect;
  * refresh tokens expire after 7 days. The app then reports `not_linked` and asks to
    connect again.
* Before release, publish the app ("In production").
* `drive.file` is a non-sensitive scope, so Google's security assessment is not
  required.
