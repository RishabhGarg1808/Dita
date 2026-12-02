#include "Graph.h"

Graph::Graph(Analyzer* analyze) : analyzer_(analyze) {
    reset();
}

void Graph::onPacketArrives(pcpp::RawPacket* packet, pcpp::PcapLiveDevice* /*dev*/, void* /*cookie*/) {
    if (packet == nullptr) {
        return;
    }
    pcpp::Packet parsedPacket(packet);
    consumePacket(parsedPacket);
    if (analyzer_ != nullptr) {
        analyzer_->packetSwitcher(&parsedPacket);
    }
}

void Graph::consumePacket(const pcpp::Packet& packet) {
    const uint64_t pktBytes = packet.getRawPacket() != nullptr
                                  ? static_cast<uint64_t>(packet.getRawPacket()->getRawDataLen())
                                  : 0;
    totalCount_.fetch_add(1, std::memory_order_relaxed);
    totalBytes_.fetch_add(pktBytes, std::memory_order_relaxed);

    if (packet.isPacketOfType(pcpp::TCP)) {
        tcpCount_.fetch_add(1, std::memory_order_relaxed);
        tcpBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    } else if (packet.isPacketOfType(pcpp::UDP)) {
        udpCount_.fetch_add(1, std::memory_order_relaxed);
        udpBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    } else if (packet.isPacketOfType(pcpp::ICMP) || packet.isPacketOfType(pcpp::ICMPv6)) {
        icmpCount_.fetch_add(1, std::memory_order_relaxed);
        icmpBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    } else if (packet.isPacketOfType(pcpp::ARP)) {
        arpCount_.fetch_add(1, std::memory_order_relaxed);
    }

    if (packet.isPacketOfType(pcpp::DNS)) {
        dnsCount_.fetch_add(1, std::memory_order_relaxed);
        dnsBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    }
    if (packet.isPacketOfType(pcpp::HTTPRequest) ||
        packet.isPacketOfType(pcpp::HTTPResponse) ||
        packet.isPacketOfType(pcpp::HTTP)) {
        httpCount_.fetch_add(1, std::memory_order_relaxed);
        httpBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    }
    if (packet.isPacketOfType(pcpp::SSL)) {
        sslCount_.fetch_add(1, std::memory_order_relaxed);
        sslBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    }
    if (packet.isPacketOfType(pcpp::SSH)) {
        sshCount_.fetch_add(1, std::memory_order_relaxed);
        sshBytes_.fetch_add(pktBytes, std::memory_order_relaxed);
    }
}

Graph::ServiceStats Graph::getServiceStats() const {
    ServiceStats s;
    s.tcpPacketCount = tcpCount_.load(std::memory_order_relaxed);
    s.udpPacketCount = udpCount_.load(std::memory_order_relaxed);
    s.httpPacketCount = httpCount_.load(std::memory_order_relaxed);
    s.icmpPacketCount = icmpCount_.load(std::memory_order_relaxed);
    s.sslPacketCount = sslCount_.load(std::memory_order_relaxed);
    s.dnsPacketCount = dnsCount_.load(std::memory_order_relaxed);
    s.sshPacketCount = sshCount_.load(std::memory_order_relaxed);
    s.arpPacketCount = arpCount_.load(std::memory_order_relaxed);
    s.totalPacketCount = totalCount_.load(std::memory_order_relaxed);
    s.totalBytes = totalBytes_.load(std::memory_order_relaxed);

    s.tcpBytes = tcpBytes_.load(std::memory_order_relaxed);
    s.udpBytes = udpBytes_.load(std::memory_order_relaxed);
    s.httpBytes = httpBytes_.load(std::memory_order_relaxed);
    s.icmpBytes = icmpBytes_.load(std::memory_order_relaxed);
    s.sslBytes = sslBytes_.load(std::memory_order_relaxed);
    s.dnsBytes = dnsBytes_.load(std::memory_order_relaxed);
    s.sshBytes = sshBytes_.load(std::memory_order_relaxed);
    return s;
}

Graph::ServiceRates Graph::sampleRates() {
    ServiceRates rates;
    const auto now = std::chrono::steady_clock::now();
    const ServiceStats current = getServiceStats();

    if (!hasBaseline_) {
        hasBaseline_ = true;
        lastSampleTime_ = now;
        lastSample_ = current;
        return rates;
    }

    const double dt = std::chrono::duration<double>(now - lastSampleTime_).count();
    if (dt <= 0.0) {
        return rates;
    }

    auto diffRate = [dt](uint64_t cur, uint64_t prev) -> double {
        return cur >= prev ? static_cast<double>(cur - prev) / dt : 0.0;
    };

    rates.tcp = diffRate(current.tcpPacketCount, lastSample_.tcpPacketCount);
    rates.udp = diffRate(current.udpPacketCount, lastSample_.udpPacketCount);
    rates.http = diffRate(current.httpPacketCount, lastSample_.httpPacketCount);
    rates.icmp = diffRate(current.icmpPacketCount, lastSample_.icmpPacketCount);
    rates.ssl = diffRate(current.sslPacketCount, lastSample_.sslPacketCount);
    rates.dns = diffRate(current.dnsPacketCount, lastSample_.dnsPacketCount);
    rates.ssh = diffRate(current.sshPacketCount, lastSample_.sshPacketCount);
    rates.total = diffRate(current.totalPacketCount, lastSample_.totalPacketCount);
    rates.bytesPerSec = diffRate(current.totalBytes, lastSample_.totalBytes);

    rates.tcpBps = diffRate(current.tcpBytes, lastSample_.tcpBytes);
    rates.udpBps = diffRate(current.udpBytes, lastSample_.udpBytes);
    rates.httpBps = diffRate(current.httpBytes, lastSample_.httpBytes);
    rates.icmpBps = diffRate(current.icmpBytes, lastSample_.icmpBytes);
    rates.sslBps = diffRate(current.sslBytes, lastSample_.sslBytes);
    rates.dnsBps = diffRate(current.dnsBytes, lastSample_.dnsBytes);
    rates.sshBps = diffRate(current.sshBytes, lastSample_.sshBytes);

    lastSampleTime_ = now;
    lastSample_ = current;
    return rates;
}

void Graph::reset() {
    tcpCount_.store(0, std::memory_order_relaxed);
    udpCount_.store(0, std::memory_order_relaxed);
    httpCount_.store(0, std::memory_order_relaxed);
    icmpCount_.store(0, std::memory_order_relaxed);
    sslCount_.store(0, std::memory_order_relaxed);
    dnsCount_.store(0, std::memory_order_relaxed);
    sshCount_.store(0, std::memory_order_relaxed);
    arpCount_.store(0, std::memory_order_relaxed);
    totalCount_.store(0, std::memory_order_relaxed);
    totalBytes_.store(0, std::memory_order_relaxed);

    tcpBytes_.store(0, std::memory_order_relaxed);
    udpBytes_.store(0, std::memory_order_relaxed);
    httpBytes_.store(0, std::memory_order_relaxed);
    icmpBytes_.store(0, std::memory_order_relaxed);
    sslBytes_.store(0, std::memory_order_relaxed);
    dnsBytes_.store(0, std::memory_order_relaxed);
    sshBytes_.store(0, std::memory_order_relaxed);

    hasBaseline_ = false;
    lastSample_ = ServiceStats{};
}
