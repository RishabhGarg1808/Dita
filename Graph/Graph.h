#ifndef DITA_GRAPH_H
#define DITA_GRAPH_H

#include <atomic>
#include <chrono>
#include <cstdint>

#include "RawPacket.h"
#include "PcapLiveDevice.h"
#include "core/analyzer/Analyzer.h"

class Graph {
public:
    struct ServiceStats {
        uint64_t tcpPacketCount = 0;
        uint64_t udpPacketCount = 0;
        uint64_t httpPacketCount = 0;
        uint64_t icmpPacketCount = 0;
        uint64_t sslPacketCount = 0;
        uint64_t dnsPacketCount = 0;
        uint64_t sshPacketCount = 0;
        uint64_t arpPacketCount = 0;
        uint64_t totalPacketCount = 0;
        uint64_t totalBytes = 0;

        uint64_t tcpBytes = 0;
        uint64_t udpBytes = 0;
        uint64_t httpBytes = 0;
        uint64_t icmpBytes = 0;
        uint64_t sslBytes = 0;
        uint64_t dnsBytes = 0;
        uint64_t sshBytes = 0;
    };

    struct ServiceRates {
        double tcp = 0.0;
        double udp = 0.0;
        double http = 0.0;
        double icmp = 0.0;
        double ssl = 0.0;
        double dns = 0.0;
        double ssh = 0.0;
        double total = 0.0;
        double bytesPerSec = 0.0;

        double tcpBps = 0.0;
        double udpBps = 0.0;
        double httpBps = 0.0;
        double icmpBps = 0.0;
        double sslBps = 0.0;
        double dnsBps = 0.0;
        double sshBps = 0.0;
    };

    explicit Graph(Analyzer* analyzer);

    void onPacketArrives(pcpp::RawPacket* packet, pcpp::PcapLiveDevice* dev, void* cookie);
    void consumePacket(const pcpp::Packet& packet);
    ServiceStats getServiceStats() const;
    ServiceRates sampleRates();
    void reset();

private:
    Analyzer* analyzer_;

    std::atomic<uint64_t> tcpCount_{0};
    std::atomic<uint64_t> udpCount_{0};
    std::atomic<uint64_t> httpCount_{0};
    std::atomic<uint64_t> icmpCount_{0};
    std::atomic<uint64_t> sslCount_{0};
    std::atomic<uint64_t> dnsCount_{0};
    std::atomic<uint64_t> sshCount_{0};
    std::atomic<uint64_t> arpCount_{0};
    std::atomic<uint64_t> totalCount_{0};
    std::atomic<uint64_t> totalBytes_{0};

    std::atomic<uint64_t> tcpBytes_{0};
    std::atomic<uint64_t> udpBytes_{0};
    std::atomic<uint64_t> httpBytes_{0};
    std::atomic<uint64_t> icmpBytes_{0};
    std::atomic<uint64_t> sslBytes_{0};
    std::atomic<uint64_t> dnsBytes_{0};
    std::atomic<uint64_t> sshBytes_{0};

    bool hasBaseline_ = false;
    std::chrono::steady_clock::time_point lastSampleTime_{};
    ServiceStats lastSample_{};
};

#endif // DITA_GRAPH_H
