#include <chrono>
#include <cstdint>
#include <iostream>
#include <vector>

#include "Graph/Graph.h"
#include "core/analyzer/Analyzer.h"
#include "core/metrics/ProcessMetrics.h"
#include "pcapplusplus/DnsLayer.h"
#include "pcapplusplus/EthLayer.h"
#include "pcapplusplus/IPv4Layer.h"
#include "pcapplusplus/Packet.h"
#include "pcapplusplus/PayloadLayer.h"
#include "pcapplusplus/TcpLayer.h"
#include "pcapplusplus/UdpLayer.h"

namespace {

pcpp::RawPacket makeTcpRaw(uint16_t srcPort, uint16_t dstPort, uint32_t dstIpHost) {
    pcpp::Packet pkt(128);
    pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                    pcpp::MacAddress("66:77:88:99:aa:bb"),
                                    PCPP_ETHERTYPE_IP), true);
    pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.5"),
                                     pcpp::IPv4Address(dstIpHost)), true);
    auto* tcp = new pcpp::TcpLayer(srcPort, dstPort);
    tcp->getTcpHeader()->ackFlag = 1;
    pkt.addLayer(tcp, true);
    static const uint8_t payload[64] = {0x41};
    pkt.addLayer(new pcpp::PayloadLayer(payload, sizeof(payload)), true);
    pkt.computeCalculateFields();
    return *pkt.getRawPacket();
}

pcpp::RawPacket makeDnsRaw(uint16_t srcPort) {
    pcpp::Packet pkt(256);
    pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                    pcpp::MacAddress("66:77:88:99:aa:bb"),
                                    PCPP_ETHERTYPE_IP), true);
    pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.5"),
                                     pcpp::IPv4Address("1.1.1.1")), true);
    pkt.addLayer(new pcpp::UdpLayer(srcPort, 53), true);
    auto* dns = new pcpp::DnsLayer();
    dns->addQuery("bench.example.com", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN);
    pkt.addLayer(dns, true);
    pkt.computeCalculateFields();
    return *pkt.getRawPacket();
}

} // namespace

int main() {
    constexpr size_t kPacketCount = 200000;
    constexpr size_t kPoolSize = 256;

    std::vector<pcpp::RawPacket> pool;
    pool.reserve(kPoolSize);
    for (size_t i = 0; i < kPoolSize; ++i) {
        if (i % 8 == 0) {
            pool.push_back(makeDnsRaw(static_cast<uint16_t>(40000 + i)));
        } else {
            const uint32_t ip = htonl(0x5db8d800U + static_cast<uint32_t>(i % 64));
            pool.push_back(makeTcpRaw(static_cast<uint16_t>(45000 + (i % 32)), 443, ip));
        }
    }

    Analyzer analyzer;
    analyzer.setInterfaceIpv4("10.0.0.5");
    Graph graph(&analyzer);
    ProcessMetrics metrics;
    metrics.sample();

    uint64_t totalBytes = 0;
    const auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kPacketCount; ++i) {
        pcpp::RawPacket& raw = pool[i % kPoolSize];
        totalBytes += static_cast<uint64_t>(raw.getRawDataLen());
        graph.onPacketArrives(&raw, nullptr, &graph);
    }
    const auto t1 = std::chrono::steady_clock::now();
    const ProcessResourceSample proc = metrics.sample();

    const double elapsedSec = std::chrono::duration<double>(t1 - t0).count();
    const double kpps = (static_cast<double>(kPacketCount) / elapsedSec) / 1000.0;
    const double mbps = (static_cast<double>(totalBytes) * 8.0 / elapsedSec) / 1e6;
    const double nsPerPkt = (elapsedSec * 1e9) / static_cast<double>(kPacketCount);

    std::cout << "Packets processed : " << kPacketCount << "\n"
              << "Elapsed           : " << elapsedSec << " s\n"
              << "Throughput        : " << kpps << " kpps (" << mbps << " Mbps)\n"
              << "Per-packet cost   : " << nsPerPkt << " ns/pkt\n"
              << "Active flows      : " << analyzer.activeFlowCount() << "\n"
              << "RSS memory        : " << proc.rssMb << " MB\n";
    return 0;
}
