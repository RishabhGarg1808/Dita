#include "Utils.h"

#include <cstdio>
#include "pcapplusplus/IPv4Layer.h"
#include "pcapplusplus/IPv6Layer.h"

namespace DitaUtils {

bool extractIpAddresses(const pcpp::Packet* packet, IpAddressKey& srcIp, IpAddressKey& dstIp) {
    if (packet == nullptr) {
        return false;
    }
    if (auto* ipv4 = packet->getLayerOfType<pcpp::IPv4Layer>(); ipv4 != nullptr) {
        srcIp = IpAddressKey::fromPcpp(pcpp::IPAddress(ipv4->getSrcIPv4Address()));
        dstIp = IpAddressKey::fromPcpp(pcpp::IPAddress(ipv4->getDstIPv4Address()));
        return true;
    }
    if (auto* ipv6 = packet->getLayerOfType<pcpp::IPv6Layer>(); ipv6 != nullptr) {
        srcIp = IpAddressKey::fromPcpp(pcpp::IPAddress(ipv6->getSrcIPv6Address()));
        dstIp = IpAddressKey::fromPcpp(pcpp::IPAddress(ipv6->getDstIPv6Address()));
        return true;
    }
    return false;
}

std::string sourceIPExtractor(const pcpp::Packet* packet) {
    IpAddressKey src;
    IpAddressKey dst;
    if (extractIpAddresses(packet, src, dst)) {
        return src.toString();
    }
    return {};
}

std::string destIPExtractor(const pcpp::Packet* packet) {
    IpAddressKey src;
    IpAddressKey dst;
    if (extractIpAddresses(packet, src, dst)) {
        return dst.toString();
    }
    return {};
}

std::string formatMac(const uint8_t* mac6) {
    if (mac6 == nullptr) {
        return {};
    }
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac6[0], mac6[1], mac6[2], mac6[3], mac6[4], mac6[5]);
    return std::string(buf);
}

} // namespace DitaUtils
