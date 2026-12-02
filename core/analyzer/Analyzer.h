#ifndef DITA_ANALYZER_H
#define DITA_ANALYZER_H

#include <QObject>
#include <QString>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/analyzer/FlowTypes.h"
#include "pcapplusplus/Packet.h"

class Analyzer : public QObject {
    Q_OBJECT
public:
    static constexpr size_t kMaxTrackedFlows = 8192;
    static constexpr int kClosedFlowGraceSeconds = 5;
    static constexpr int kIdleFlowTimeoutSeconds = 60;
    static constexpr int kIcmpWindowSeconds = 5;
    static constexpr int kIcmpAlertThreshold = 3;
    static constexpr int kAlertCooldownSeconds = 10;

    explicit Analyzer(QObject* parent = nullptr);
    ~Analyzer() override = default;

    void packetSwitcher(pcpp::Packet* packet);

    void setInterfaceIpv4(const std::string& interfaceIpv4);
    void setInterfaceIpv6(const std::string& interfaceIpv6);

    void cleanupDeadConnections();
    void reset();

    std::vector<FlowSnapshot> getFlowSnapshot() const;
    size_t activeFlowCount() const;

    static std::string getProtocolAsString(pcpp::ProtocolType protocolType);
    static FlowKey makeCanonicalKey(const IpAddressKey& aIp, uint16_t aPort,
                                    const IpAddressKey& bIp, uint16_t bPort,
                                    uint8_t protocol);

signals:
    void emit_icmp(const QString& source, const QString& detail);
    void emit_ssh(const QString& source, const QString& status);
    void emit_arp(const QString& ip, const QString& detail);

private:
    struct FlowRecord {
        IpAddressKey srcIp;
        IpAddressKey dstIp;
        uint16_t srcPort = 0;
        uint16_t dstPort = 0;
        uint8_t protocol = 0;
        FlowEntry entry;
    };

    struct SshSession {
        bool alive = false;
        std::string banner;
        std::chrono::steady_clock::time_point lastAlert{};
    };

    struct IcmpTracker {
        int count = 0;
        std::chrono::steady_clock::time_point windowStart{};
        std::chrono::steady_clock::time_point lastAlert{};
    };

    struct ArpRecord {
        std::array<uint8_t, 6> mac{};
        std::chrono::steady_clock::time_point lastAlert{};
    };

    struct ParsedL7 {
        std::string protocol;
        std::string detail;
        std::string sshBanner;
    };

    mutable std::mutex flowsMutex_;
    IpAddressKey interfaceIpv4_;
    IpAddressKey interfaceIpv6_;

    std::unordered_map<FlowKey, FlowRecord, FlowKeyHash> flows_;
    std::unordered_map<FlowKey, SshSession, FlowKeyHash> sshSessions_;
    std::unordered_map<uint32_t, ArpRecord> arpTable_;

    // Key hash helper for IpAddressKey in unordered_map
    struct IpKeyHash {
        size_t operator()(const IpAddressKey& k) const;
    };
    std::unordered_map<IpAddressKey, IcmpTracker, IpKeyHash> icmpByIp_;

    FlowDirection classifyDirectionLocked(const IpAddressKey& srcIp,
                                          const IpAddressKey& dstIp) const;

    void tcpAnalyze(const pcpp::Packet* packet,
                    const IpAddressKey& srcIp,
                    const IpAddressKey& dstIp,
                    size_t pktLen,
                    std::chrono::steady_clock::time_point now,
                    std::vector<AlertEvent>& alerts);

    void udpAnalyze(const pcpp::Packet* packet,
                    const IpAddressKey& srcIp,
                    const IpAddressKey& dstIp,
                    size_t pktLen,
                    std::chrono::steady_clock::time_point now);

    void icmpAnalyze(const pcpp::Packet* packet,
                     const IpAddressKey& srcIp,
                     const IpAddressKey& dstIp,
                     uint8_t proto,
                     size_t pktLen,
                     std::chrono::steady_clock::time_point now,
                     std::vector<AlertEvent>& alerts);

    void arpAnalyze(const pcpp::Packet* packet,
                    size_t pktLen,
                    std::chrono::steady_clock::time_point now,
                    std::vector<AlertEvent>& alerts);

    void sshAnalyzeLocked(const pcpp::Packet* packet,
                          const FlowKey& flowKey,
                          const IpAddressKey& remoteIp,
                          bool isClosing,
                          std::chrono::steady_clock::time_point now,
                          ParsedL7& l7,
                          std::vector<AlertEvent>& alerts);

    static void inspectL7(const pcpp::Packet* packet, uint8_t transportProto, ParsedL7& out);
    static void inspectDns(const pcpp::Packet* packet, ParsedL7& out);
    static void inspectTls(const pcpp::Packet* packet, ParsedL7& out);
    static void inspectHttp(const pcpp::Packet* packet, ParsedL7& out);
    static void inspectSsh(const pcpp::Packet* packet, ParsedL7& out);

    FlowRecord& upsertFlowLocked(const FlowKey& canonicalKey,
                                 const IpAddressKey& srcIp, uint16_t srcPort,
                                 const IpAddressKey& dstIp, uint16_t dstPort,
                                 uint8_t proto,
                                 size_t pktLen,
                                 std::chrono::steady_clock::time_point now);

    void cleanupDeadConnectionsLocked(std::chrono::steady_clock::time_point now);
    void evictOldestFlowsLocked(size_t count);
    void dispatchAlerts(const std::vector<AlertEvent>& alerts);
};

#endif // DITA_ANALYZER_H
