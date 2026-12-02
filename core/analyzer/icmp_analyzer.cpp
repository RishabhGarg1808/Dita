#include "Analyzer.h"

#include "pcapplusplus/IcmpLayer.h"
#include "pcapplusplus/IcmpV6Layer.h"

namespace {

const char* icmpTypeToString(pcpp::IcmpMessageType type) {
    switch (type) {
        case pcpp::ICMP_ECHO_REPLY:
            return "Echo Reply";
        case pcpp::ICMP_DEST_UNREACHABLE:
            return "Dest Unreachable";
        case pcpp::ICMP_REDIRECT:
            return "Redirect";
        case pcpp::ICMP_ECHO_REQUEST:
            return "Echo Request";
        case pcpp::ICMP_TIME_EXCEEDED:
            return "Time Exceeded";
        default:
            return "ICMP";
    }
}

const char* icmpv6TypeToString(pcpp::ICMPv6MessageType type) {
    switch (type) {
        case pcpp::ICMPv6MessageType::ICMPv6_ECHO_REQUEST:
            return "Echo Request";
        case pcpp::ICMPv6MessageType::ICMPv6_ECHO_REPLY:
            return "Echo Reply";
        case pcpp::ICMPv6MessageType::ICMPv6_DESTINATION_UNREACHABLE:
            return "Dest Unreachable";
        case pcpp::ICMPv6MessageType::ICMPv6_TIME_EXCEEDED:
            return "Time Exceeded";
        case pcpp::ICMPv6MessageType::ICMPv6_ROUTER_SOLICITATION:
            return "Router Solicitation";
        case pcpp::ICMPv6MessageType::ICMPv6_ROUTER_ADVERTISEMENT:
            return "Router Advertisement";
        case pcpp::ICMPv6MessageType::ICMPv6_NEIGHBOR_SOLICITATION:
            return "Neighbor Solicitation";
        case pcpp::ICMPv6MessageType::ICMPv6_NEIGHBOR_ADVERTISEMENT:
            return "Neighbor Advertisement";
        default:
            return "ICMPv6";
    }
}

} // namespace

void Analyzer::icmpAnalyze(const pcpp::Packet* packet,
                           const IpAddressKey& srcIp,
                           const IpAddressKey& dstIp,
                           uint8_t proto,
                           size_t pktLen,
                           std::chrono::steady_clock::time_point now,
                           std::vector<AlertEvent>& alerts) {
    std::string typeStr = (proto == 58) ? "ICMPv6" : "ICMP";
    if (proto == 1) {
        if (auto* icmp = packet->getLayerOfType<pcpp::IcmpLayer>(); icmp != nullptr) {
            typeStr = icmpTypeToString(icmp->getMessageType());
        }
    } else if (proto == 58) {
        if (auto* icmp6 = packet->getLayerOfType<pcpp::IcmpV6Layer>(); icmp6 != nullptr) {
            typeStr = icmpv6TypeToString(icmp6->getMessageType());
        }
    }

    const FlowKey canonicalKey = makeCanonicalKey(srcIp, 0, dstIp, 0, proto);

    std::lock_guard<std::mutex> lock(flowsMutex_);
    FlowRecord& rec = upsertFlowLocked(canonicalKey, srcIp, 0, dstIp, 0, proto, pktLen, now);
    rec.entry.l7Protocol = (proto == 58) ? "ICMPv6" : "ICMP";
    rec.entry.l7Detail = typeStr;

    const bool srcIsLocal = (interfaceIpv4_.isValid() && srcIp == interfaceIpv4_) ||
                            (interfaceIpv6_.isValid() && srcIp == interfaceIpv6_);
    const IpAddressKey& peerIp = srcIsLocal ? dstIp : srcIp;

    auto& tracker = icmpByIp_[peerIp];
    if (tracker.windowStart.time_since_epoch().count() == 0 ||
        std::chrono::duration_cast<std::chrono::seconds>(now - tracker.windowStart).count() >=
            kIcmpWindowSeconds) {
        tracker.windowStart = now;
        tracker.count = 1;
        return;
    }

    tracker.count++;
    if (tracker.count >= kIcmpAlertThreshold) {
        const auto sinceAlert = std::chrono::duration_cast<std::chrono::seconds>(
                                    now - tracker.lastAlert)
                                    .count();
        if (tracker.lastAlert.time_since_epoch().count() == 0 ||
            sinceAlert >= kAlertCooldownSeconds) {
            tracker.lastAlert = now;
            alerts.push_back({AlertEvent::Kind::Icmp,
                              peerIp.toString(),
                              typeStr + " (" + std::to_string(tracker.count) + " pkts/" +
                                  std::to_string(kIcmpWindowSeconds) + "s)"});
        }
    }
}
