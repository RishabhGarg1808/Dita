#ifndef DITA_FLOW_TYPES_H
#define DITA_FLOW_TYPES_H

#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>

#include "pcapplusplus/IpAddress.h"

enum class FlowDirection : uint8_t {
    Incoming = 0,
    Outgoing = 1,
    Local = 2
};

enum class TcpState : uint8_t {
    None = 0,
    SynSent,
    SynReceived,
    Established,
    FinWait,
    Closed,
    Reset
};

inline constexpr uint8_t kProtoArp = 253;

struct IpAddressKey {
    uint8_t family = 0; // 0 = unset, 4 = IPv4, 6 = IPv6
    std::array<uint8_t, 16> bytes{};

    bool isValid() const { return family == 4 || family == 6; }

    bool operator==(const IpAddressKey& other) const {
        if (family != other.family) {
            return false;
        }
        if (family == 4) {
            return std::memcmp(bytes.data(), other.bytes.data(), 4) == 0;
        }
        if (family == 6) {
            return std::memcmp(bytes.data(), other.bytes.data(), 16) == 0;
        }
        return true;
    }

    static IpAddressKey fromPcpp(const pcpp::IPAddress& addr) {
        IpAddressKey key;
        if (addr.isZero()) {
            return key;
        }
        if (addr.isIPv4()) {
            key.family = 4;
            std::memcpy(key.bytes.data(), addr.getIPv4().toBytes(), 4);
        } else if (addr.isIPv6()) {
            key.family = 6;
            std::memcpy(key.bytes.data(), addr.getIPv6().toBytes(), 16);
        }
        return key;
    }

    static IpAddressKey fromIPv4Bytes(const uint8_t* raw4) {
        IpAddressKey key;
        if (raw4 != nullptr) {
            key.family = 4;
            std::memcpy(key.bytes.data(), raw4, 4);
        }
        return key;
    }

    static IpAddressKey fromString(const std::string& str) {
        IpAddressKey key;
        if (str.empty()) {
            return key;
        }
        struct in_addr v4{};
        if (inet_pton(AF_INET, str.c_str(), &v4) == 1) {
            key.family = 4;
            std::memcpy(key.bytes.data(), &v4, 4);
            return key;
        }
        struct in6_addr v6{};
        if (inet_pton(AF_INET6, str.c_str(), &v6) == 1) {
            key.family = 6;
            std::memcpy(key.bytes.data(), &v6, 16);
        }
        return key;
    }

    std::string toString() const {
        char buf[INET6_ADDRSTRLEN] = {};
        if (family == 4) {
            if (inet_ntop(AF_INET, bytes.data(), buf, sizeof(buf)) != nullptr) {
                return std::string(buf);
            }
        } else if (family == 6) {
            if (inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)) != nullptr) {
                return std::string(buf);
            }
        }
        return {};
    }
};

struct FlowKey {
    IpAddressKey srcIp;
    IpAddressKey dstIp;
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    uint8_t protocol = 0;

    bool operator==(const FlowKey& other) const {
        return protocol == other.protocol &&
               srcPort == other.srcPort &&
               dstPort == other.dstPort &&
               srcIp == other.srcIp &&
               dstIp == other.dstIp;
    }
};

struct FlowKeyHash {
    static uint64_t fnv1a(const uint8_t* data, size_t len, uint64_t seed) {
        uint64_t h = seed;
        for (size_t i = 0; i < len; ++i) {
            h ^= data[i];
            h *= 1099511628211ULL;
        }
        return h;
    }

    size_t operator()(const FlowKey& key) const {
        uint64_t h = 14695981039346656037ULL;
        const size_t srcLen = key.srcIp.family == 4 ? 4 : (key.srcIp.family == 6 ? 16 : 0);
        const size_t dstLen = key.dstIp.family == 4 ? 4 : (key.dstIp.family == 6 ? 16 : 0);
        h ^= key.srcIp.family;
        h *= 1099511628211ULL;
        h = fnv1a(key.srcIp.bytes.data(), srcLen, h);
        h ^= key.dstIp.family;
        h *= 1099511628211ULL;
        h = fnv1a(key.dstIp.bytes.data(), dstLen, h);
        h ^= static_cast<uint64_t>(key.srcPort) << 16 | key.dstPort;
        h *= 1099511628211ULL;
        h ^= key.protocol;
        h *= 1099511628211ULL;
        return static_cast<size_t>(h);
    }
};

struct FlowEntry {
    FlowDirection direction = FlowDirection::Incoming;
    TcpState tcpState = TcpState::None;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    std::chrono::steady_clock::time_point firstSeen{};
    std::chrono::steady_clock::time_point lastSeen{};
    std::string l7Protocol;
    std::string l7Detail;
};

struct FlowSnapshot {
    std::string srcIp;
    std::string dstIp;
    uint16_t srcPort = 0;
    uint16_t dstPort = 0;
    std::string protocol;
    std::string direction;
    std::string state;
    std::string l7Protocol;
    std::string l7Detail;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    int64_t idleSeconds = 0;
};

struct AlertEvent {
    enum class Kind : uint8_t {
        Icmp = 0,
        Ssh,
        Arp
    };
    Kind kind;
    std::string source;
    std::string detail;
};

inline const char* tcpStateToString(TcpState state) {
    switch (state) {
        case TcpState::SynSent:
            return "SYN_SENT";
        case TcpState::SynReceived:
            return "SYN_RECV";
        case TcpState::Established:
            return "ESTABLISHED";
        case TcpState::FinWait:
            return "FIN_WAIT";
        case TcpState::Closed:
            return "CLOSED";
        case TcpState::Reset:
            return "RESET";
        case TcpState::None:
        default:
            return "-";
    }
}

inline const char* flowDirectionToString(FlowDirection dir) {
    switch (dir) {
        case FlowDirection::Incoming:
            return "IN";
        case FlowDirection::Outgoing:
            return "OUT";
        case FlowDirection::Local:
        default:
            return "LOCAL";
    }
}

inline const char* protocolNumberToString(uint8_t proto) {
    switch (proto) {
        case 6:
            return "TCP";
        case 17:
            return "UDP";
        case 1:
            return "ICMP";
        case 58:
            return "ICMPv6";
        case kProtoArp:
            return "ARP";
        default:
            return "OTHER";
    }
}

#endif // DITA_FLOW_TYPES_H
