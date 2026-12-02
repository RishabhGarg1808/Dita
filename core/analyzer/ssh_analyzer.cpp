#include "Analyzer.h"

void Analyzer::sshAnalyzeLocked(const pcpp::Packet* packet,
                                const FlowKey& flowKey,
                                const IpAddressKey& remoteIp,
                                bool isClosing,
                                std::chrono::steady_clock::time_point now,
                                ParsedL7& l7,
                                std::vector<AlertEvent>& alerts) {
    if (packet == nullptr) {
        return;
    }

    auto& session = sshSessions_[flowKey];
    if (!l7.sshBanner.empty()) {
        session.banner = l7.sshBanner;
    }

    if (isClosing) {
        if (session.alive) {
            session.alive = false;
            alerts.push_back({AlertEvent::Kind::Ssh, remoteIp.toString(), "Disconnected"});
        }
        return;
    }

    const bool isNewOrReopened = !session.alive;
    session.alive = true;

    if (l7.protocol.empty()) {
        l7.protocol = "SSH";
    }
    if (l7.detail.empty() && !session.banner.empty()) {
        l7.detail = session.banner;
    }

    if (isNewOrReopened) {
        const auto sinceLast = std::chrono::duration_cast<std::chrono::seconds>(
                                   now - session.lastAlert)
                                   .count();
        if (session.lastAlert.time_since_epoch().count() == 0 ||
            sinceLast >= kAlertCooldownSeconds) {
            session.lastAlert = now;
            std::string detail = "Connected";
            if (!session.banner.empty()) {
                detail += " (" + session.banner + ")";
            }
            alerts.push_back({AlertEvent::Kind::Ssh, remoteIp.toString(), std::move(detail)});
        }
    }
}
