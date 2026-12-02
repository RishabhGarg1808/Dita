#ifndef DITA_UTILS_H
#define DITA_UTILS_H

#include <string>
#include "core/analyzer/FlowTypes.h"
#include "pcapplusplus/Packet.h"

namespace DitaUtils {
    bool extractIpAddresses(const pcpp::Packet* packet, IpAddressKey& srcIp, IpAddressKey& dstIp);
    std::string sourceIPExtractor(const pcpp::Packet* packet);
    std::string destIPExtractor(const pcpp::Packet* packet);
    std::string formatMac(const uint8_t* mac6);
}

#endif // DITA_UTILS_H
