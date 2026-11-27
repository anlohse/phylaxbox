/*
 * appui.cpp
 *
 *  Created on: 15 de fev. de 2025
 *      Author: alanl
 */
#include "appui.h"

#include "app_page.h"
#include "async_bind.h"
#include "dropbox_link.h"
#include "bridge_reply.h"
#include "browser_origins.h"
#include "file_dialog.h"
#include "ipc/local_channel.h"
#include "storage/device_id.h"
#include "storage/device_settings.h"

#include <chrono>
#include <future>
#include <memory>

#ifndef PB_DROPBOX_APP_KEY
#define PB_DROPBOX_APP_KEY ""
#endif
#ifndef PB_GOOGLE_CLIENT_ID
#define PB_GOOGLE_CLIENT_ID ""
#endif
#ifndef PB_GOOGLE_CLIENT_SECRET
#define PB_GOOGLE_CLIENT_SECRET ""
#endif

#ifndef PB_WEBVIEW_DEVTOOLS
#define PB_WEBVIEW_DEVTOOLS 0 // developer tools only in Debug builds
#endif

app_ui::app_ui()
    : w(PB_WEBVIEW_DEVTOOLS != 0, nullptr),
      m_store(pb::device_settings::load(pb::device_settings::default_path()).effective_vault_path()),
      m_bridge(m_store, pb::load_or_create_device_id(pb::default_device_id_path()),
               pb::device_settings::default_path(), make_hooks()),
      m_pairings(pb::app::browser_pairings::default_path()),
      m_browser(m_store, m_bridge, m_pairings, make_browser_hooks(),
                std::vector<std::string>(std::begin(pb::app::BROWSER_EXTENSION_ORIGINS),
                                         std::end(pb::app::BROWSER_EXTENSION_ORIGINS)),
                make_browser_ui_hooks()),
      m_sync(m_store, pb::load_or_create_device_id(pb::default_device_id_path()), m_http,
             pb::app::sync_service::cloud_keys{PB_DROPBOX_APP_KEY, PB_GOOGLE_CLIENT_ID, PB_GOOGLE_CLIENT_SECRET},
             make_sync_hooks()) {
	w.set_title("PhylaxBox");
	w.set_size(1000, 700, WEBVIEW_HINT_NONE);

	// Exposed to the page as window.<name>(...) -> Promise<{ok, code, message, ...}>.
	// Bound before the page loads so the functions exist when its script runs.
	using b = pb::app::vault_bridge;
	expose("vault_status", &b::status);
	expose("vault_create", &b::create);
	expose("vault_unlock", &b::unlock);
	expose("vault_recover", &b::recover);
	expose("vault_lock", &b::lock);
	expose("vault_choose", &b::choose_vault);
	expose("vault_use_default", &b::use_default_vault);
	expose("vault_list", &b::list);
	expose("vault_get", &b::get);
	expose("vault_reveal", &b::reveal);
	expose("vault_add", &b::add);
	expose("vault_update", &b::update);
	expose("vault_delete", &b::remove);
	expose("vault_favorite", &b::favorite);
	expose("vault_copy", &b::copy);
	expose("settings_get", &b::settings_get);
	expose("settings_set_device", &b::settings_set_device);
	expose("settings_set_vault", &b::settings_set_vault);
	expose("password_change", &b::change_password);
	expose("recovery_regenerate", &b::regenerate_recovery_key);
	expose("recovery_remove", &b::remove_recovery_key);
	expose("backups_list", &b::backups_list);
	expose("backup_restore", &b::backup_restore);
	expose("vault_unlock_backup", &b::unlock_from_backup);
	expose("password_generate", &b::generate);
	expose("passphrase_generate", &b::generate_passphrase);
	expose("app_info", &b::app_info);
	expose_call("browsers_list", [this](const std::string& r) { return m_browser.clients(r); });
	expose_call("browser_revoke", [this](const std::string& r) { return m_browser.revoke(r); });
	expose_call("browser_pair_answer", [this](const std::string& r) { return m_browser.pair_answer(r); });
	expose("vault_reveal_conflict", &b::reveal_conflict);
	expose("vault_resolve_conflict", &b::resolve_conflict);
	expose_call("sync_status", [this](const std::string& r) { return m_sync.status(r); });
	expose_call("sync_connect", [this](const std::string& r) { return m_sync.connect(r); });
	expose_call("sync_open_from_cloud", [this](const std::string& r) { return m_sync.open_from_cloud(r); });
	expose_call("sync_disconnect", [this](const std::string& r) { return m_sync.disconnect(r); });
	expose_call("sync_now", [this](const std::string& r) { return m_sync.sync_now(r); });

	w.set_html(std::string(reinterpret_cast<const char*>(pb::app::APP_PAGE_HTML),
	                       sizeof(pb::app::APP_PAGE_HTML)));

	// Lock on OS session lock / minimize, if the vault preferences ask for it.
	if (auto window = w.window(); window.ok()) {
		pb::app::session_watcher::callbacks cb;
		cb.on_session_locked = [this] { on_lock_event(pb::app::vault_bridge::lock_event::session_locked); };
		cb.on_minimized = [this] { on_lock_event(pb::app::vault_bridge::lock_event::minimized); };
		m_session_watcher = std::make_unique<pb::app::session_watcher>(window.value(), std::move(cb));
	}

	// Browser extension connections (through the native messaging host). If
	// another instance already serves them, this one simply does not.
	m_browser.start(pb::ipc::default_endpoint());
}

void app_ui::notify_page(const std::string& js) {
	if (m_closing) return;
	w.dispatch([this, js] {
		if (!m_closing) w.eval(js);
	});
}

void app_ui::on_lock_event(pb::app::vault_bridge::lock_event event) {
	m_worker.post([this, event] {
		if (!m_bridge.auto_lock(event) || m_closing) return;
		const char* reason = event == pb::app::vault_bridge::lock_event::session_locked ? "session" : "minimize";
		notify_page(std::string("window.pbOnAutoLock && window.pbOnAutoLock('") + reason + "')");
	});
}

pb::app::vault_bridge::hooks app_ui::make_hooks() {
	pb::app::vault_bridge::hooks h;
	// Runs on the worker thread: hand the secret to the UI thread (where the
	// clipboard lives) and schedule the clearing.
	h.copy_to_clipboard = [this](pb::secure_string&& text, std::chrono::seconds clear_after) {
		if (m_closing) return false;
		auto secret = std::make_shared<pb::secure_string>(std::move(text));
		w.dispatch([this, secret] { m_clipboard.copy(pb::view(*secret)); });
		m_clipboard_timer.schedule(clear_after, [this] {
			if (!m_closing) w.dispatch([this] { m_clipboard.clear_if_ours(); });
		});
		return true;
	};
	// Called on the worker thread; the sync service only schedules work.
	h.on_changed = [this] { m_sync.vault_changed(); };
	h.on_unlocked = [this] { m_sync.vault_unlocked(); };
	h.on_lock = [this] {
		m_sync.vault_locked();
		m_clipboard_timer.cancel();
		if (!m_closing) w.dispatch([this] { m_clipboard.clear_if_ours(); });
	};
	// Runs on the worker thread: the dialog must run on the UI thread, so
	// dispatch it there and wait (giving up if the window is closing).
	h.choose_file = [this](const pb::app::file_dialog_request& request) -> std::optional<std::string> {
		auto result = std::make_shared<std::promise<std::optional<std::string>>>();
		auto future = result->get_future();
		w.dispatch([this, request, result] {
			void* parent = nullptr;
			if (auto window = w.window(); window.ok()) parent = window.value();
			result->set_value(pb::app::choose_vault_file(parent, request));
		});
		while (future.wait_for(std::chrono::milliseconds(100)) != std::future_status::ready) {
			if (m_closing) return std::nullopt;
		}
		return future.get();
	};
	return h;
}

void app_ui::run_on_worker(const std::function<void()>& job) {
	// If the worker is already stopping the job is dropped, never run later
	// (the caller's stack would be gone).
	auto done = std::make_shared<std::promise<void>>();
	auto finished = done->get_future();
	if (!m_worker.post([&job, done] {
		    job();
		    done->set_value();
	    })) {
		return;
	}
	finished.wait();
}

pb::app::sync_service::hooks app_ui::make_sync_hooks() {
	pb::app::sync_service::hooks h;
	h.run_on_worker = [this](const std::function<void()>& job) { run_on_worker(job); };
	h.open_browser = [](const std::string& url) { return pb::app::open_in_default_browser(url); };
	h.on_status = [this](const std::string& status) {
		notify_page("window.pbOnSyncStatus && window.pbOnSyncStatus(" + status + ")");
	};
	return h;
}

pb::app::browser_hooks app_ui::make_browser_hooks() {
	pb::app::browser_hooks h;
	// Called from connection threads: run the job on the vault worker and
	// wait. If the worker is already stopping the job is dropped, never run
	// later (the caller's stack would be gone).
	h.run_on_worker = [this](const std::function<void()>& job) {
		auto done = std::make_shared<std::promise<void>>();
		auto finished = done->get_future();
		if (!m_worker.post([&job, done] {
			    job();
			    done->set_value();
		    })) {
			return;
		}
		finished.wait();
	};
	h.copy_to_clipboard = make_hooks().copy_to_clipboard;
	h.on_vault_unlocked = [this] { notify_page("window.pbOnVaultChanged && window.pbOnVaultChanged('unlocked')"); };
	h.on_vault_locked = [this] {
		m_clipboard_timer.cancel();
		if (!m_closing) w.dispatch([this] { m_clipboard.clear_if_ours(); });
		notify_page("window.pbOnVaultChanged && window.pbOnVaultChanged('locked')");
	};
	h.on_activity = [this] { notify_page("window.pbOnActivity && window.pbOnActivity()"); };
	h.on_entries_changed = [this] { notify_page("window.pbOnVaultChanged && window.pbOnVaultChanged('entries')"); };
	return h;
}

pb::app::browser_service::ui_hooks app_ui::make_browser_ui_hooks() {
	pb::app::browser_service::ui_hooks h;
	h.on_pairing_request = [this](const pb::app::pairing_broker::request& r) {
		const std::string data = pb::app::to_reply({{"id", pb::to_secure(r.id)},
		                                            {"code", pb::to_secure(r.code)},
		                                            {"browser", pb::to_secure(r.browser)}});
		if (m_closing) return;
		w.dispatch([this, data] {
			if (m_closing) return;
			if (auto window = w.window(); window.ok()) pb::app::present_window(window.value());
			w.eval("window.pbOnPairingRequest && window.pbOnPairingRequest(" + data + ")");
		});
	};
	h.on_pairing_closed = [this](const std::string& id) {
		const std::string arg = pb::app::to_reply(pb::to_secure(id));
		notify_page("window.pbOnPairingClosed && window.pbOnPairingClosed(" + arg + ")");
	};
	return h;
}

void app_ui::expose(const std::string& name, bridge_method method) {
	pb::app::bind_async(w, m_worker, m_closing, name,
	                    [this, method](const std::string& request) { return (m_bridge.*method)(request); });
}

void app_ui::expose_call(const std::string& name, std::function<std::string(const std::string&)> call) {
	pb::app::bind_async(w, m_worker, m_closing, name, std::move(call));
}

void app_ui::shut_down() {
	m_closing = true;
	// Browser sessions first: they may be waiting for jobs on the worker,
	// which keeps running until they are done.
	m_browser.stop();
	m_sync.stop();
	m_worker.stop();
	m_clipboard_timer.cancel();
}

app_ui::~app_ui() {
	shut_down();
	m_session_watcher.reset();
	m_store.lock();
}

void app_ui::show() {
	w.run();
	// The window is gone: do not leave a password behind on the clipboard.
	shut_down();
	m_clipboard.clear_if_ours();
}
