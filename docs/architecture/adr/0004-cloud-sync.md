# ADR 0004: Cloud synchronization (Dropbox first)

Status: accepted · 2026-11-27

## Context

Spec §6 calls for offline-first synchronization through the user's own cloud account:

* only the encrypted vault is uploaded;
* revision-checked uploads;
* a three-way merge, with explicit user intervention for conflicts;
* rollback detection;
* refresh tokens kept in the operating system's credential store.

The Dropbox client (PKCE, app folder, conditional uploads) existed since Phase 4 began.
It was not yet connected to the app.

## Decisions

### What is synchronized

* The cloud holds one file: the encrypted vault, byte for byte the local `*.phylaxbox`.
* Next to the vault, each device keeps two files:
  * `<vault>.sync.json`: provider, account, the provider revision and the vault revision
    of the last synchronized file. Not secret.
  * `<vault>.sync-base`: that file itself, still encrypted. It is the common ancestor
    for three-way merges.

### One synchronization pass (`core/sync/sync_engine.cpp`)

1. Download the cloud copy. If there is none, upload this vault, creating the file
   only if it still does not exist.
2. Decrypt it with the key in memory. It must be the same vault and intact; otherwise
   the result is `foreign` and nothing changes.
3. **Rollback check:** a vault revision lower than the last one synchronized is refused
   (`rollback`). Nothing is merged or uploaded.
4. Compare and act:
   * Cloud unchanged, local changed: upload, conditional on the cloud revision.
   * Local unchanged since the base, cloud changed: adopt the cloud file as it is,
     including its key slots.
   * Both changed: three-way merge (below), save locally with a backup, then upload,
     conditional on the revision that was merged.
5. If an upload loses a race (another device saved first), start again from step 1, at
   most three times.
6. Only after a confirmed upload or adoption, record the new base and revisions.

Network calls run on the sync service's thread. Every vault access runs on the app's
vault worker thread, so the UI stays responsive.

### Three-way merge (`core/sync/merge.cpp`)

* Entries changed on one side take that side's version.
* An entry changed on both sides is merged field by field.
* **A field changed to different values on both sides keeps this device's value.** The
  other value is recorded in the entry's `conflicts` list
  ([format](../../vault-format/README.md)). The project owner chose this option over
  stopping the sync to ask: synchronization continues, no value is lost, and the app
  marks the entry (⚠) so the user can pick "keep the current one" or "use this one".
* A conflict resolved on one device stays resolved after the merge.
* A deletion wins only over an entry the other side did not change. An entry edited on
  one side and deleted on the other is kept, so an edit is never silently lost.
* Tombstones are united. Preferences merge key by key.

### Master password changes

* Key slots follow the newer version: a password changed on another device reaches this
  one with the cloud copy. The user then unlocks with the new password, and the app says
  so.
* When only this device changed its slots since the base, this device's slots are kept.

### Tokens and connection

* OAuth 2 with PKCE opens the system browser and uses a loopback redirect
  (`http://127.0.0.1:8881/phylaxbox/callback`).
* The refresh token is stored in the Windows Credential Manager, or in the Secret
  Service via libsecret on Linux, keyed by vault file.
* Without a credential store, the token stays in memory for the session and the UI says
  so.
* Disconnecting revokes the token at Dropbox and forgets the account. The cloud copy
  stays.
* "I already have a vault in Dropbox" on the first-run screen downloads the cloud copy
  where there is no local vault. The user then unlocks it with the master password.
  The anti-rollback revision is learned at the first synchronization.

### When synchronization runs

* 5 s after the last change.
* Right after unlocking.
* Every 5 minutes while unlocked.
* When offline, again after 30 s, doubling up to 10 min.
* `rollback`, `foreign` and `not_linked` stop automatic attempts until the user acts.

## Consequences

* The file in the cloud is exactly what the app writes locally. Dropbox sees only
  ciphertext, file sizes and timing.
* A cloud copy put back to an older version is detected, as long as this device has
  synchronized a newer one before.
* Two devices that synchronized nothing in common (no base) merge with an empty base.
  Every differing field becomes a conflict for the user to resolve. Nothing is
  overwritten.
* Google Drive will reuse the engine through `cloud_storage`. Only the provider client
  and its OAuth registration are new.
* Builds without `DROPBOX_APP_KEY` hide synchronization.
