#include "Analyzer.h"

#include "pcapplusplus/TcpLayer.h"

namespace {

TcpState advanceTcpState(TcpState current, const pcpp::tcphdr* hdr) {
    if (hdr == nullptr) {
        return current;
    }
    if (hdr->rstFlag == 1) {
        return TcpState::Reset;
    }
    if (hdr->finFlag == 1) {
        if (current == TcpState::FinWait) {
            return TcpState::Closed;
        }
        return TcpState::FinWait;
    }
    if (hdr->synFlag == 1 && hdr->ackFlag == 0) {
        return TcpState::SynSent;
    }
    if (hdr->synFlag == 1 && hdr->ackFlag == 1) {
        return TcpState::SynReceived;
    }
    if (hdr->ackFlag == 1) {
        if (current == TcpState::FinWait) {
            return TcpState::Closed;
        }
        if (current == TcpState::None ||
            current == TcpState::SynSent ||
            current == TcpState::SynReceived) {
            return TcpState::Established;
        }
    }
    return current == TcpState::None ? TcpState::Established : current;
}

} // namespace

void Analyzer::tcpAnalyze(const pcpp::Packet* packet,
                          const IpAddressKey& srcIp,
                          const IpAddressKey& dstIp,
                          size_t pktLen,
                          std::chrono::steady_clock::time_point now,
                          std::vector<AlertEvent>& alerts) {
    auto* tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
    if (tcpLayer == nullptr) {
        return;
    }

    const uint16_t srcPort = tcpLayer->getSrcPort();
    const uint16_t dstPort = tcpLayer->getDstPort();
    const pcpp::tcphdr* hdr = tcpLayer->getTcpHeader();
    const bool isClosing = (hdr != nullptr) && (hdr->rstFlag == 1 || hdr->finFlag == 1);

    const FlowKey canonicalKey = makeCanonicalKey(srcIp, srcPort, dstIp, dstPort, 6);

    ParsedL7 l7;
    inspectL7(packet, 6, l7);

    std::lock_guard<std::mutex> lock(flowsMutex_);
    FlowRecord& rec = upsertFlowLocked(canonicalKey, srcIp, srcPort, dstIp, dstPort, 6, pktLen, now);
    rec.entry.tcpState = advanceTcpState(rec.entry.tcpState, hdr);

    if (!l7.protocol.empty()) {
        rec.entry.l7Protocol = l7.protocol;
    }
    if (!l7.detail.empty()) {
        if (rec.entry.l7Detail.empty() || l7.protocol == "HTTP" || l7.protocol == "TLS") {
            rec.entry.l7Detail = l7.detail;
        }
    }

    if (packet->isPacketOfType(pcpp::SSH) || sshSessions_.find(canonicalKey) != sshSessions_.end()) {
        const IpAddressKey& remoteIp = (rec.entry.direction == FlowDirection::Outgoing) ? dstIp : srcIp;
        sshAnalyzeLocked(packet, canonicalKey, remoteIp, isClosing, now, l7, alerts);
        if (!l7.protocol.empty()) {
            rec.entry.l7Protocol = l7.protocol;
        }
        if (!l7.detail.empty()) {
            rec.entry.l7Detail = l7.detail;
        }
    }
}
