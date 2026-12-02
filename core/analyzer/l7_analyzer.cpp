#include "Analyzer.h"

#include <cstring>

#include "core/analyzer/utils/Utils.h"
#include "pcapplusplus/ArpLayer.h"
#include "pcapplusplus/DnsLayer.h"
#include "pcapplusplus/DnsResource.h"
#include "pcapplusplus/DnsResourceData.h"
#include "pcapplusplus/HttpLayer.h"
#include "pcapplusplus/SSHLayer.h"
#include "pcapplusplus/SSLHandshake.h"
#include "pcapplusplus/SSLLayer.h"

namespace {

const char* dnsTypeToString(pcpp::DnsType t) {
    switch (t) {
        case pcpp::DNS_TYPE_A:
            return "A";
        case pcpp::DNS_TYPE_AAAA:
            return "AAAA";
        case pcpp::DNS_TYPE_CNAME:
            return "CNAME";
        case pcpp::DNS_TYPE_MX:
            return "MX";
        case pcpp::DNS_TYPE_NS:
            return "NS";
        case pcpp::DNS_TYPE_PTR:
            return "PTR";
        case pcpp::DNS_TYPE_TXT:
            return "TXT";
        case pcpp::DNS_TYPE_SRV:
            return "SRV";
        default:
            return "DNS";
    }
}

const char* dnsRcodeToString(uint16_t rcode) {
    switch (rcode) {
        case 0:
            return "NOERROR";
        case 1:
            return "FORMERR";
        case 2:
            return "SERVFAIL";
        case 3:
            return "NXDOMAIN";
        case 5:
            return "REFUSED";
        default:
            return "ERR";
    }
}

const char* httpMethodToString(pcpp::HttpRequestLayer::HttpMethod m) {
    switch (m) {
        case pcpp::HttpRequestLayer::HttpGET:
            return "GET";
        case pcpp::HttpRequestLayer::HttpHEAD:
            return "HEAD";
        case pcpp::HttpRequestLayer::HttpPOST:
            return "POST";
        case pcpp::HttpRequestLayer::HttpPUT:
            return "PUT";
        case pcpp::HttpRequestLayer::HttpDELETE:
            return "DELETE";
        case pcpp::HttpRequestLayer::HttpOPTIONS:
            return "OPTIONS";
        case pcpp::HttpRequestLayer::HttpCONNECT:
            return "CONNECT";
        case pcpp::HttpRequestLayer::HttpPATCH:
            return "PATCH";
        default:
            return "HTTP";
    }
}

std::string truncateText(const std::string& s, size_t maxLen) {
    if (s.size() <= maxLen) {
        return s;
    }
    return s.substr(0, maxLen - 3) + "...";
}

} // namespace

void Analyzer::inspectL7(const pcpp::Packet* packet, uint8_t transportProto, ParsedL7& out) {
    if (packet == nullptr) {
        return;
    }
    if (packet->isPacketOfType(pcpp::DNS)) {
        inspectDns(packet, out);
        return;
    }
    if (transportProto == 6) {
        if (packet->isPacketOfType(pcpp::SSL)) {
            inspectTls(packet, out);
            return;
        }
        if (packet->isPacketOfType(pcpp::HTTPRequest) ||
            packet->isPacketOfType(pcpp::HTTPResponse) ||
            packet->isPacketOfType(pcpp::HTTP)) {
            inspectHttp(packet, out);
            return;
        }
        if (packet->isPacketOfType(pcpp::SSH)) {
            inspectSsh(packet, out);
        }
    }
}

void Analyzer::inspectDns(const pcpp::Packet* packet, ParsedL7& out) {
    auto* dns = packet->getLayerOfType<pcpp::DnsLayer>();
    if (dns == nullptr) {
        return;
    }
    out.protocol = "DNS";

    const pcpp::dnshdr* hdr = dns->getDnsHeader();
    const bool isResponse = (hdr != nullptr && hdr->queryOrResponse == 1);

    std::string queryPart;
    if (auto* query = dns->getFirstQuery(); query != nullptr) {
        queryPart = std::string(dnsTypeToString(query->getDnsType())) + " " +
                    truncateText(query->getName(), 64);
    }

    if (!isResponse) {
        out.detail = queryPart.empty() ? "Query" : queryPart;
        return;
    }

    std::string answerData;
    for (auto* ans = dns->getFirstAnswer(); ans != nullptr; ans = dns->getNextAnswer(ans)) {
        auto data = ans->getData();
        if (data != nullptr) {
            std::string val = data->toString();
            if (!val.empty()) {
                answerData = truncateText(val, 48);
                break;
            }
        }
    }

    const uint16_t rcode = (hdr != nullptr) ? hdr->responseCode : 0;
    if (!queryPart.empty() && !answerData.empty()) {
        out.detail = queryPart + " -> " + answerData;
    } else if (!queryPart.empty()) {
        out.detail = queryPart + " [" + dnsRcodeToString(rcode) + "]";
    } else {
        out.detail = std::string("Response [") + dnsRcodeToString(rcode) + "]";
    }
}

void Analyzer::inspectTls(const pcpp::Packet* packet, ParsedL7& out) {
    out.protocol = "TLS";
    auto* hs = packet->getLayerOfType<pcpp::SSLHandshakeLayer>();
    if (hs == nullptr) {
        return;
    }

    if (auto* ch = hs->getHandshakeMessageOfType<pcpp::SSLClientHelloMessage>(); ch != nullptr) {
        std::string version = ch->getHandshakeVersion().toString(true);
        if (auto* supVer = ch->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
            supVer != nullptr) {
            const auto versions = supVer->getSupportedVersions();
            for (const auto& v : versions) {
                auto verCopy = v;
                if (verCopy.asEnum(true) == pcpp::SSLVersion::TLS1_3) {
                    version = "TLS 1.3";
                    break;
                }
            }
        }
        std::string sni;
        if (auto* sniExt = ch->getExtensionOfType<pcpp::SSLServerNameIndicationExtension>();
            sniExt != nullptr) {
            sni = truncateText(sniExt->getHostName(), 64);
        }
        if (!sni.empty()) {
            out.detail = "SNI: " + sni + " (" + version + ")";
        } else {
            out.detail = "ClientHello (" + version + ")";
        }
        return;
    }

    if (auto* sh = hs->getHandshakeMessageOfType<pcpp::SSLServerHelloMessage>(); sh != nullptr) {
        std::string version = sh->getHandshakeVersion().toString(true);
        if (auto* supVer = sh->getExtensionOfType<pcpp::SSLSupportedVersionsExtension>();
            supVer != nullptr) {
            const auto versions = supVer->getSupportedVersions();
            if (!versions.empty()) {
                auto verCopy = versions.front();
                version = verCopy.toString(true);
            }
        }
        if (auto* cipher = sh->getCipherSuite(); cipher != nullptr) {
            out.detail = version + " (" + truncateText(cipher->asString(), 40) + ")";
        } else {
            out.detail = "ServerHello (" + version + ")";
        }
    }
}

void Analyzer::inspectHttp(const pcpp::Packet* packet, ParsedL7& out) {
    if (auto* req = packet->getLayerOfType<pcpp::HttpRequestLayer>(); req != nullptr) {
        out.protocol = "HTTP";
        std::string method = "HTTP";
        std::string uri;
        if (auto* firstLine = req->getFirstLine(); firstLine != nullptr) {
            method = httpMethodToString(firstLine->getMethod());
            uri = firstLine->getUri();
        }
        std::string host;
        if (auto* hostField = req->getFieldByName(PCPP_HTTP_HOST_FIELD); hostField != nullptr) {
            host = hostField->getFieldValue();
        }
        out.detail = method + " " + truncateText(host + uri, 72);
        return;
    }

    if (auto* resp = packet->getLayerOfType<pcpp::HttpResponseLayer>(); resp != nullptr) {
        out.protocol = "HTTP";
        if (auto* firstLine = resp->getFirstLine(); firstLine != nullptr) {
            out.detail = "HTTP " + std::to_string(firstLine->getStatusCodeAsInt()) + " " +
                         truncateText(firstLine->getStatusCodeString(), 32);
        }
    }
}

void Analyzer::inspectSsh(const pcpp::Packet* packet, ParsedL7& out) {
    out.protocol = "SSH";
    if (auto* idMsg = packet->getLayerOfType<pcpp::SSHIdentificationMessage>(); idMsg != nullptr) {
        std::string banner = idMsg->getIdentificationMessage();
        while (!banner.empty() && (banner.back() == '\r' || banner.back() == '\n')) {
            banner.pop_back();
        }
        if (!banner.empty()) {
            out.sshBanner = truncateText(banner, 48);
            out.detail = out.sshBanner;
        }
    }
}

void Analyzer::arpAnalyze(const pcpp::Packet* packet,
                          size_t pktLen,
                          std::chrono::steady_clock::time_point now,
                          std::vector<AlertEvent>& alerts) {
    auto* arp = packet->getLayerOfType<pcpp::ArpLayer>();
    if (arp == nullptr) {
        return;
    }

    const pcpp::IPv4Address senderIp = arp->getSenderIpAddr();
    const pcpp::MacAddress senderMac = arp->getSenderMacAddress();
    const uint32_t ipInt = senderIp.toInt();

    const IpAddressKey srcKey = IpAddressKey::fromPcpp(pcpp::IPAddress(senderIp));
    const IpAddressKey dstKey = IpAddressKey::fromPcpp(pcpp::IPAddress(arp->getTargetIpAddr()));
    const FlowKey canonicalKey = makeCanonicalKey(srcKey, 0, dstKey, 0, kProtoArp);

    std::array<uint8_t, 6> macBytes{};
    senderMac.copyTo(macBytes.data());
    const bool isZeroMac = (macBytes == std::array<uint8_t, 6>{0, 0, 0, 0, 0, 0});

    std::lock_guard<std::mutex> lock(flowsMutex_);
    FlowRecord& rec = upsertFlowLocked(canonicalKey, srcKey, 0, dstKey, 0, kProtoArp, pktLen, now);
    rec.entry.l7Protocol = "ARP";
    rec.entry.l7Detail = arp->isRequest()
                             ? ("Who has " + arp->getTargetIpAddr().toString() + "?")
                             : (senderIp.toString() + " is at " + senderMac.toString());

    if (ipInt == 0 || isZeroMac) {
        return;
    }

    auto it = arpTable_.find(ipInt);
    if (it == arpTable_.end()) {
        ArpRecord record;
        record.mac = macBytes;
        arpTable_.emplace(ipInt, record);
        return;
    }

    if (it->second.mac != macBytes) {
        const std::string oldMac = DitaUtils::formatMac(it->second.mac.data());
        const std::string newMac = DitaUtils::formatMac(macBytes.data());
        it->second.mac = macBytes;

        const auto sinceAlert = std::chrono::duration_cast<std::chrono::seconds>(
                                    now - it->second.lastAlert)
                                    .count();
        if (it->second.lastAlert.time_since_epoch().count() == 0 ||
            sinceAlert >= kAlertCooldownSeconds) {
            it->second.lastAlert = now;
            alerts.push_back({AlertEvent::Kind::Arp,
                              senderIp.toString(),
                              "MAC changed " + oldMac + " -> " + newMac});
        }
    }
}
