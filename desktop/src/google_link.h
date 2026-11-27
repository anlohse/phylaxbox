#ifndef PB_GOOGLE_LINK_H_
#define PB_GOOGLE_LINK_H_

#include "sync/http_transport.h"

#include <chrono>
#include <functional>
#include <string>

namespace pb::app {

// "Connect Google Drive": loopback listener on a free port, the consent page
// in the system browser, then the code exchanged with PKCE. Returns the
// refresh token. Throws like link_dropbox().
std::string link_google(sync::http_transport& http, const std::string& client_id, const std::string& client_secret,
                        const std::function<bool(const std::string& url)>& open_browser,
                        std::chrono::seconds timeout = std::chrono::minutes(5));

} // namespace pb::app

#endif // PB_GOOGLE_LINK_H_
