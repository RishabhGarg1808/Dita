#include "Analyzer.h"

#include <algorithm>
#include <cstring>

#include "core/analyzer/utils/Utils.h"
#include "pcapplusplus/ArpLayer.h"
#include "pcapplusplus/IcmpLayer.h"
#include "pcapplusplus/IcmpV6Layer.h"
#include "pcapplusplus/RawPacket.h"
#include "pcapplusplus/TcpLayer.h"
#include "pcapplusplus/UdpLayer.h"

namespace {

int compareEndpoints(const IpAddressKey& aIp, uint16_t aPort,
                     const IpAddressKey& bIp, uint16_t bPort) {
    if (aIp.family != bIp.family) {
        return aIp.family < bIp.family ? -1 : 1;
    }
    const size_t len = aIp.family == 4 ? 4 : (aIp.family == 6 ? 16 : 0);
    if (len > 0) {
        const int cmp = std::memcmp(aIp.bytes.data(), bIp.bytes.data(), len);
        if (cmp != 0) {
            return cmp;
        }
    }
    if (aPort != bPort) {
        return aPort < bPort ? -1 : 1;
    }
    return 0;
}

} // namespace

size_t Analyzer::IpKeyHash::operator()(const IpAddressKey& k) const {
    const size_t len = k.family == 4 ? 4 : (k.family == 6 ? 16 : 0);
    uint64_t h = 14695981039346656037ULL ^ k.family;
    h *= 1099511628211ULL;
    return static_cast<size_t>(FlowKeyHash::fnv1a(k.bytes.data(), len, h));
}

Analyzer::Analyzer(QObject* parent) : QObject(parent) {
    flows_.reserve(1024);
}

std::string Analyzer::getProtocolAsString(pcpp::ProtocolType protocolType) {
    switch (protocolType) {
        case pcpp::Ethernet:
            return "Ethernet";
        case pcpp::ARP:
            return "ARP";
        case pcpp::ICMP:
            return "ICMP";
        case pcpp::ICMPv6:
            return "ICMPv6";
        case pcpp::IPv4:
            return "IPv4";
        case pcpp::IPv6:
            return "IPv6";
        case pcpp::HTTPRequest:
        case pcpp::HTTPResponse:
            return "HTTP";
        case pcpp::SSL:
            return "TLS";
        case pcpp::DNS:
            return "DNS";
        case pcpp::TCP:
            return "TCP";
        case pcpp::UDP:
            return "UDP";
        case pcpp::SSH:
            return "SSH";
        default:
            return "";
    }
}

FlowKey Analyzer::makeCanonicalKey(const IpAddressKey& aIp, uint16_t aPort,
                                   const IpAddressKey& bIp, uint16_t bPort,
                                   uint8_t protocol) {
    FlowKey key;
    key.protocol = protocol;
    if (compareEndpoints(aIp, aPort, bIp, bPort) <= 0) {
        key.srcIp = aIp;
        key.srcPort = aPort;
        key.dstIp = bIp;
        key.dstPort = bPort;
    } else {
        key.srcIp = bIp;
        key.srcPort = bPort;
        key.dstIp = aIp;
        key.dstPort = aPort;
    }
    return key;
}

void Analyzer::setInterfaceIpv4(const std::string& interfaceIpv4) {
    std::lock_guard<std::mutex> lock(flowsMutex_);
    interfaceIpv4_ = IpAddressKey::fromString(interfaceIpv4);
}

void Analyzer::setInterfaceIpv6(const std::string& interfaceIpv6) {
    std::lock_guard<std::mutex> lock(flowsMutex_);
    interfaceIpv6_ = IpAddressKey::fromString(interfaceIpv6);
}

FlowDirection Analyzer::classifyDirectionLocked(const IpAddressKey& srcIp,
                                                const IpAddressKey& dstIp) const {
    const bool srcIsLocal = (interfaceIpv4_.isValid() && srcIp == interfaceIpv4_) ||
                            (interfaceIpv6_.isValid() && srcIp == interfaceIpv6_);
    const bool dstIsLocal = (interfaceIpv4_.isValid() && dstIp == interfaceIpv4_) ||
                            (interfaceIpv6_.isValid() && dstIp == interfaceIpv6_);
    if (srcIsLocal && dstIsLocal) {
        return FlowDirection::Local;
    }
    if (srcIsLocal) {
        return FlowDirection::Outgoing;
    }
    return FlowDirection::Incoming;
}

Analyzer::FlowRecord& Analyzer::upsertFlowLocked(const FlowKey& canonicalKey,
                                                 const IpAddressKey& srcIp, uint16_t srcPort,
                                                 const IpAddressKey& dstIp, uint16_t dstPort,
                                                 uint8_t proto,
                                                 size_t pktLen,
                                                 std::chrono::steady_clock::time_point now) {
    auto it = flows_.find(canonicalKey);
    if (it == flows_.end()) {
        if (flows_.size() >= kMaxTrackedFlows) {
            cleanupDeadConnectionsLocked(now);
            if (flows_.size() >= kMaxTrackedFlows) {
                evictOldestFlowsLocked(kMaxTrackedFlows / 8);
            }
        }
        FlowRecord rec;
        rec.srcIp = srcIp;
        rec.dstIp = dstIp;
        rec.srcPort = srcPort;
        rec.dstPort = dstPort;
        rec.protocol = proto;
        rec.entry.direction = classifyDirectionLocked(srcIp, dstIp);
        rec.entry.firstSeen = now;
        rec.entry.lastSeen = now;
        it = flows_.emplace(canonicalKey, std::move(rec)).first;
    }
    it->second.entry.packets++;
    it->second.entry.bytes += pktLen;
    it->second.entry.lastSeen = now;
    return it->second;
}

void Analyzer::packetSwitcher(pcpp::Packet* packet) {
    if (packet == nullptr) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    const size_t pktLen = packet->getRawPacket() != nullptr
                              ? static_cast<size_t>(packet->getRawPacket()->getRawDataLen())
                              : 0;

    std::vector<AlertEvent> alerts;

    if (packet->isPacketOfType(pcpp::ARP)) {
        arpAnalyze(packet, pktLen, now, alerts);
        dispatchAlerts(alerts);
        return;
    }

    IpAddressKey srcIp;
    IpAddressKey dstIp;
    if (!DitaUtils::extractIpAddresses(packet, srcIp, dstIp)) {
        return;
    }

    if (packet->isPacketOfType(pcpp::TCP)) {
        tcpAnalyze(packet, srcIp, dstIp, pktLen, now, alerts);
    } else if (packet->isPacketOfType(pcpp::UDP)) {
        udpAnalyze(packet, srcIp, dstIp, pktLen, now);
    } else if (packet->isPacketOfType(pcpp::ICMP)) {
        icmpAnalyze(packet, srcIp, dstIp, 1, pktLen, now, alerts);
    } else if (packet->isPacketOfType(pcpp::ICMPv6)) {
        icmpAnalyze(packet, srcIp, dstIp, 58, pktLen, now, alerts);
    }

    dispatchAlerts(alerts);
}

void Analyzer::dispatchAlerts(const std::vector<AlertEvent>& alerts) {
    for (const auto& ev : alerts) {
        switch (ev.kind) {
            case AlertEvent::Kind::Icmp:
                emit emit_icmp(QString::fromStdString(ev.source),
                               QString::fromStdString(ev.detail));
                break;
            case AlertEvent::Kind::Ssh:
                emit emit_ssh(QString::fromStdString(ev.source),
                              QString::fromStdString(ev.detail));
                break;
            case AlertEvent::Kind::Arp:
                emit emit_arp(QString::fromStdString(ev.source),
                              QString::fromStdString(ev.detail));
                break;
        }
    }
}

void Analyzer::cleanupDeadConnections() {
    std::lock_guard<std::mutex> lock(flowsMutex_);
    cleanupDeadConnectionsLocked(std::chrono::steady_clock::now());
}

void Analyzer::cleanupDeadConnectionsLocked(std::chrono::steady_clock::time_point now) {
    for (auto it = flows_.begin(); it != flows_.end();) {
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(
                             now - it->second.entry.lastSeen)
                             .count();
        const bool isClosedTcp = (it->second.entry.tcpState == TcpState::Closed ||
                                  it->second.entry.tcpState == TcpState::Reset);
        if ((isClosedTcp && age >= kClosedFlowGraceSeconds) ||
            age >= kIdleFlowTimeoutSeconds) {
            sshSessions_.erase(it->first);
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = icmpByIp_.begin(); it != icmpByIp_.end();) {
        const auto age = std::chrono::duration_cast<std::chrono::seconds>(
                             now - it->second.windowStart)
                             .count();
        if (age >= kIdleFlowTimeoutSeconds) {
            it = icmpByIp_.erase(it);
        } else {
            ++it;
        }
    }
}

void Analyzer::evictOldestFlowsLocked(size_t count) {
    if (count == 0 || flows_.empty()) {
        return;
    }
    std::vector<std::pair<std::chrono::steady_clock::time_point, FlowKey>> entries;
    entries.reserve(flows_.size());
    for (const auto& kv : flows_) {
        entries.emplace_back(kv.second.entry.lastSeen, kv.first);
    }
    const size_t toRemove = std::min(count, entries.size());
    std::nth_element(entries.begin(),
                     entries.begin() + static_cast<ptrdiff_t>(toRemove),
                     entries.end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    for (size_t i = 0; i < toRemove; ++i) {
        sshSessions_.erase(entries[i].second);
        flows_.erase(entries[i].second);
    }
}

void Analyzer::reset() {
    std::lock_guard<std::mutex> lock(flowsMutex_);
    flows_.clear();
    sshSessions_.clear();
    icmpByIp_.clear();
    arpTable_.clear();
}

std::vector<FlowSnapshot> Analyzer::getFlowSnapshot() const {
    const auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lock(flowsMutex_);
    std::vector<FlowSnapshot> out;
    out.reserve(flows_.size());

    for (const auto& kv : flows_) {
        const auto& rec = kv.second;
        FlowSnapshot snap;
        snap.srcIp = rec.srcIp.toString();
        snap.dstIp = rec.dstIp.toString();
        snap.srcPort = rec.srcPort;
        snap.dstPort = rec.dstPort;
        snap.protocol = protocolNumberToString(rec.protocol);
        snap.direction = flowDirectionToString(rec.entry.direction);
        snap.state = rec.protocol == 6 ? tcpStateToString(rec.entry.tcpState) : "-";
        snap.l7Protocol = rec.entry.l7Protocol;
        snap.l7Detail = rec.entry.l7Detail;
        snap.packets = rec.entry.packets;
        snap.bytes = rec.entry.bytes;
        snap.idleSeconds = std::max<int64_t>(
            0,
            std::chrono::duration_cast<std::chrono::seconds>(now - rec.entry.lastSeen).count());
        out.push_back(std::move(snap));
    }

    std::sort(out.begin(), out.end(), [](const FlowSnapshot& a, const FlowSnapshot& b) {
        if (a.idleSeconds != b.idleSeconds) {
            return a.idleSeconds < b.idleSeconds;
        }
        return a.bytes > b.bytes;
    });
    return out;
}

size_t Analyzer::activeFlowCount() const {
    std::lock_guard<std::mutex> lock(flowsMutex_);
    return flows_.size();
}
