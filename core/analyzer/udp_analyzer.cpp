#include "Analyzer.h"

#include "pcapplusplus/UdpLayer.h"

void Analyzer::udpAnalyze(const pcpp::Packet* packet,
                          const IpAddressKey& srcIp,
                          const IpAddressKey& dstIp,
                          size_t pktLen,
                          std::chrono::steady_clock::time_point now) {
    auto* udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
    if (udpLayer == nullptr) {
        return;
    }

    const uint16_t srcPort = udpLayer->getSrcPort();
    const uint16_t dstPort = udpLayer->getDstPort();
    const FlowKey canonicalKey = makeCanonicalKey(srcIp, srcPort, dstIp, dstPort, 17);

    ParsedL7 l7;
    inspectL7(packet, 17, l7);

    std::lock_guard<std::mutex> lock(flowsMutex_);
    FlowRecord& rec = upsertFlowLocked(canonicalKey, srcIp, srcPort, dstIp, dstPort, 17, pktLen, now);
    if (!l7.protocol.empty()) {
        rec.entry.l7Protocol = l7.protocol;
    }
    if (!l7.detail.empty()) {
        // Prefer richer response details over the initial query summary
        if (rec.entry.l7Detail.empty() || l7.detail.find("->") != std::string::npos) {
            rec.entry.l7Detail = l7.detail;
        }
    }
}
