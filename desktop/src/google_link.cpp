#include "google_link.h"

#include "models/pbexceptions.h"
#include "oauth_loopback.h"
#include "sync/google_drive.h"

namespace pb::app {

std::string link_google(sync::http_transport& http, const std::string& client_id, const std::string& client_secret,
                        const std::function<bool(const std::string& url)>& open_browser,
                        std::chrono::seconds timeout) {
    if (client_id.empty()) {
        throw pbexception(ErrorCodes::NOT_IMPLEMENTED, "this build has no Google client (PB_GOOGLE_CLIENT_ID)");
    }
    const auto pkce = sync::dropbox::pkce_pair::generate();
    const auto state = sync::dropbox::random_state();

    // Google accepts any loopback port for desktop clients: take a free one.
    oauth_loopback_receiver receiver(0);
    receiver.start(state);
    const std::string redirect_uri = receiver.redirect_uri();
    if (!open_browser(sync::google::build_authorize_url(client_id, redirect_uri, pkce, state))) {
        throw pbexception(ErrorCodes::NETWORK_ERROR, "could not open the browser");
    }
    const std::string code = receiver.wait_for_code(timeout);
    receiver.stop();

    const auto tokens = sync::google::exchange_code(http, client_id, client_secret, code, pkce.verifier, redirect_uri);
    if (tokens.refresh_token.empty()) {
        throw authentication_exception(ErrorCodes::UNAUTHORIZED, "Google returned no refresh token");
    }
    return tokens.refresh_token;
}

} // namespace pb::app
