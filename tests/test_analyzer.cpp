#include <QtTest/QtTest>
#include <QSignalSpy>

#include <chrono>
#include <cstring>
#include <thread>
#include <vector>

#include "DevHandler.h"
#include "Graph/Graph.h"
#include "core/analyzer/Analyzer.h"
#include "core/metrics/Capabilities.h"
#include "core/metrics/ProcessMetrics.h"
#include "pcapplusplus/ArpLayer.h"
#include "pcapplusplus/DnsLayer.h"
#include "pcapplusplus/EthLayer.h"
#include "pcapplusplus/HttpLayer.h"
#include "pcapplusplus/IPv4Layer.h"
#include "pcapplusplus/IcmpLayer.h"
#include "pcapplusplus/Packet.h"
#include "pcapplusplus/PayloadLayer.h"
#include "pcapplusplus/TcpLayer.h"
#include "pcapplusplus/UdpLayer.h"

namespace {

pcpp::Packet reparsePacket(pcpp::Packet& crafted) {
    crafted.computeCalculateFields();
    const pcpp::RawPacket* raw = crafted.getRawPacket();
    auto* copyRaw = new pcpp::RawPacket(*raw);
    return pcpp::Packet(copyRaw, true);
}

pcpp::Packet makeTcpPacket(const char* srcIp, uint16_t srcPort,
                           const char* dstIp, uint16_t dstPort,
                           bool syn, bool ack, bool fin, bool rst,
                           const uint8_t* payload = nullptr, size_t payloadLen = 0) {
    pcpp::Packet pkt(128 + payloadLen);
    auto* eth = new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                   pcpp::MacAddress("66:77:88:99:aa:bb"),
                                   PCPP_ETHERTYPE_IP);
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(srcIp), pcpp::IPv4Address(dstIp));
    auto* tcp = new pcpp::TcpLayer(srcPort, dstPort);
    tcp->getTcpHeader()->synFlag = syn ? 1 : 0;
    tcp->getTcpHeader()->ackFlag = ack ? 1 : 0;
    tcp->getTcpHeader()->finFlag = fin ? 1 : 0;
    tcp->getTcpHeader()->rstFlag = rst ? 1 : 0;
    pkt.addLayer(eth, true);
    pkt.addLayer(ip, true);
    pkt.addLayer(tcp, true);
    if (payload != nullptr && payloadLen > 0) {
        pkt.addLayer(new pcpp::PayloadLayer(payload, payloadLen), true);
    }
    return reparsePacket(pkt);
}

// Build a minimal valid TLS 1.2/1.3 ClientHello record carrying an SNI extension.
std::vector<uint8_t> buildTlsClientHello(const std::string& sni) {
    std::vector<uint8_t> sniExtData;
    const uint16_t nameLen = static_cast<uint16_t>(sni.size());
    const uint16_t listLen = static_cast<uint16_t>(nameLen + 3);
    sniExtData.push_back(static_cast<uint8_t>((listLen >> 8) & 0xff));
    sniExtData.push_back(static_cast<uint8_t>(listLen & 0xff));
    sniExtData.push_back(0x00); // host_name
    sniExtData.push_back(static_cast<uint8_t>((nameLen >> 8) & 0xff));
    sniExtData.push_back(static_cast<uint8_t>(nameLen & 0xff));
    sniExtData.insert(sniExtData.end(), sni.begin(), sni.end());

    // SupportedVersions extension (0x002b) advertising TLS 1.3 (0x0304)
    const std::vector<uint8_t> supVerExt = {
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04
    };

    std::vector<uint8_t> extensions;
    extensions.push_back(0x00);
    extensions.push_back(0x00); // SNI extension type 0x0000
    extensions.push_back(static_cast<uint8_t>((sniExtData.size() >> 8) & 0xff));
    extensions.push_back(static_cast<uint8_t>(sniExtData.size() & 0xff));
    extensions.insert(extensions.end(), sniExtData.begin(), sniExtData.end());
    extensions.insert(extensions.end(), supVerExt.begin(), supVerExt.end());

    std::vector<uint8_t> body;
    body.push_back(0x03);
    body.push_back(0x03); // TLS 1.2 legacy version
    body.insert(body.end(), 32, 0x11); // Random
    body.push_back(0x00); // Session ID length
    body.push_back(0x00);
    body.push_back(0x02); // Cipher suites length (2 bytes)
    body.push_back(0x13);
    body.push_back(0x01); // TLS_AES_128_GCM_SHA256
    body.push_back(0x01); // Compression methods length
    body.push_back(0x00); // null compression
    body.push_back(static_cast<uint8_t>((extensions.size() >> 8) & 0xff));
    body.push_back(static_cast<uint8_t>(extensions.size() & 0xff));
    body.insert(body.end(), extensions.begin(), extensions.end());

    std::vector<uint8_t> handshake;
    handshake.push_back(0x01); // ClientHello
    const uint32_t bodyLen = static_cast<uint32_t>(body.size());
    handshake.push_back(static_cast<uint8_t>((bodyLen >> 16) & 0xff));
    handshake.push_back(static_cast<uint8_t>((bodyLen >> 8) & 0xff));
    handshake.push_back(static_cast<uint8_t>(bodyLen & 0xff));
    handshake.insert(handshake.end(), body.begin(), body.end());

    std::vector<uint8_t> record;
    record.push_back(0x16); // Handshake
    record.push_back(0x03);
    record.push_back(0x01); // TLS 1.0 record layer
    const uint16_t hsLen = static_cast<uint16_t>(handshake.size());
    record.push_back(static_cast<uint8_t>((hsLen >> 8) & 0xff));
    record.push_back(static_cast<uint8_t>(hsLen & 0xff));
    record.insert(record.end(), handshake.begin(), handshake.end());
    return record;
}

} // namespace

class TestAnalyzer : public QObject {
    Q_OBJECT

private slots:
    void tcpStateLifecycleAndCanonicalFlow() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");

        auto syn = makeTcpPacket("10.0.0.5", 51000, "93.184.216.34", 80, true, false, false, false);
        auto synAck = makeTcpPacket("93.184.216.34", 80, "10.0.0.5", 51000, true, true, false, false);
        auto ack = makeTcpPacket("10.0.0.5", 51000, "93.184.216.34", 80, false, true, false, false);

        analyzer.packetSwitcher(&syn);
        auto flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(QString::fromStdString(flows[0].state), QString("SYN_SENT"));
        QCOMPARE(QString::fromStdString(flows[0].direction), QString("OUT"));

        analyzer.packetSwitcher(&synAck);
        flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(QString::fromStdString(flows[0].state), QString("SYN_RECV"));

        analyzer.packetSwitcher(&ack);
        flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(QString::fromStdString(flows[0].state), QString("ESTABLISHED"));
        QCOMPARE(flows[0].packets, uint64_t(3));

        auto rst = makeTcpPacket("10.0.0.5", 51000, "93.184.216.34", 80, false, false, false, true);
        analyzer.packetSwitcher(&rst);
        flows = analyzer.getFlowSnapshot();
        QCOMPARE(QString::fromStdString(flows[0].state), QString("RESET"));
    }

    void udpHostByteOrderAndDnsParsing() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");

        pcpp::Packet pkt(256);
        pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                        pcpp::MacAddress("66:77:88:99:aa:bb"),
                                        PCPP_ETHERTYPE_IP), true);
        pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.5"),
                                         pcpp::IPv4Address("1.1.1.1")), true);
        pkt.addLayer(new pcpp::UdpLayer(53530, 53), true);
        auto* dns = new pcpp::DnsLayer();
        dns->addQuery("example.com", pcpp::DNS_TYPE_A, pcpp::DNS_CLASS_IN);
        pkt.addLayer(dns, true);

        auto parsed = reparsePacket(pkt);
        analyzer.packetSwitcher(&parsed);

        const auto flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(flows[0].srcPort, uint16_t(53530));
        QCOMPARE(flows[0].dstPort, uint16_t(53));
        QCOMPARE(QString::fromStdString(flows[0].l7Protocol), QString("DNS"));
        QVERIFY(QString::fromStdString(flows[0].l7Detail).contains("example.com"));
    }

    void tlsSniExtraction() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");

        const auto tlsBytes = buildTlsClientHello("api.github.com");
        auto pkt = makeTcpPacket("10.0.0.5", 49152, "140.82.121.6", 443,
                                 false, true, false, false,
                                 tlsBytes.data(), tlsBytes.size());
        analyzer.packetSwitcher(&pkt);

        const auto flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(QString::fromStdString(flows[0].l7Protocol), QString("TLS"));
        QVERIFY(QString::fromStdString(flows[0].l7Detail).contains("api.github.com"));
        QVERIFY(QString::fromStdString(flows[0].l7Detail).contains("TLS 1.3"));
    }

    void httpInspection() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");

        pcpp::Packet pkt(512);
        pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                        pcpp::MacAddress("66:77:88:99:aa:bb"),
                                        PCPP_ETHERTYPE_IP), true);
        pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.5"),
                                         pcpp::IPv4Address("93.184.216.34")), true);
        pkt.addLayer(new pcpp::TcpLayer(50001, 80), true);
        auto* httpReq = new pcpp::HttpRequestLayer(pcpp::HttpRequestLayer::HttpGET,
                                                   "/status",
                                                   pcpp::OneDotOne);
        httpReq->addField(PCPP_HTTP_HOST_FIELD, "example.org");
        pkt.addLayer(httpReq, true);

        auto parsed = reparsePacket(pkt);
        analyzer.packetSwitcher(&parsed);

        const auto flows = analyzer.getFlowSnapshot();
        QCOMPARE(flows.size(), size_t(1));
        QCOMPARE(QString::fromStdString(flows[0].l7Protocol), QString("HTTP"));
        QVERIFY(QString::fromStdString(flows[0].l7Detail).contains("GET"));
        QVERIFY(QString::fromStdString(flows[0].l7Detail).contains("example.org/status"));
    }

    void sshBannerAndAlertDeduplication() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");
        QSignalSpy sshSpy(&analyzer, &Analyzer::emit_ssh);

        const std::string banner = "SSH-2.0-OpenSSH_9.6\r\n";
        auto sshPkt1 = makeTcpPacket("203.0.113.10", 22, "10.0.0.5", 54321,
                                     false, true, false, false,
                                     reinterpret_cast<const uint8_t*>(banner.data()),
                                     banner.size());
        auto sshPkt2 = makeTcpPacket("203.0.113.10", 22, "10.0.0.5", 54321,
                                     false, true, false, false,
                                     reinterpret_cast<const uint8_t*>(banner.data()),
                                     banner.size());
        auto sshFin = makeTcpPacket("203.0.113.10", 22, "10.0.0.5", 54321,
                                    false, true, true, false);

        analyzer.packetSwitcher(&sshPkt1);
        analyzer.packetSwitcher(&sshPkt2);
        QCOMPARE(sshSpy.count(), 1);
        QVERIFY(sshSpy.at(0).at(1).toString().contains("Connected"));
        QVERIFY(sshSpy.at(0).at(1).toString().contains("OpenSSH_9.6"));

        analyzer.packetSwitcher(&sshFin);
        QCOMPARE(sshSpy.count(), 2);
        QCOMPARE(sshSpy.at(1).at(1).toString(), QString("Disconnected"));
    }

    void icmpRateAlertAndArpConflict() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");
        QSignalSpy icmpSpy(&analyzer, &Analyzer::emit_icmp);
        QSignalSpy arpSpy(&analyzer, &Analyzer::emit_arp);

        for (int i = 0; i < 4; ++i) {
            pcpp::Packet pkt(128);
            pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                            pcpp::MacAddress("66:77:88:99:aa:bb"),
                                            PCPP_ETHERTYPE_IP), true);
            pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("198.51.100.7"),
                                             pcpp::IPv4Address("10.0.0.5")), true);
            auto* icmp = new pcpp::IcmpLayer();
            const uint8_t data[4] = {1, 2, 3, 4};
            icmp->setEchoRequestData(1, static_cast<uint16_t>(i + 1), 0, data, sizeof(data));
            pkt.addLayer(icmp, true);
            auto parsed = reparsePacket(pkt);
            analyzer.packetSwitcher(&parsed);
        }
        // Threshold is 3, cooldown suppresses duplicate on 4th packet
        QCOMPARE(icmpSpy.count(), 1);

        pcpp::Packet arp1(64);
        arp1.addLayer(new pcpp::EthLayer(pcpp::MacAddress("aa:bb:cc:dd:ee:01"),
                                         pcpp::MacAddress("ff:ff:ff:ff:ff:ff"),
                                         PCPP_ETHERTYPE_ARP), true);
        arp1.addLayer(new pcpp::ArpLayer(pcpp::ArpReply(
                                         pcpp::MacAddress("aa:bb:cc:dd:ee:01"),
                                         pcpp::IPv4Address("10.0.0.1"),
                                         pcpp::MacAddress("66:77:88:99:aa:bb"),
                                         pcpp::IPv4Address("10.0.0.5"))), true);
        auto parsedArp1 = reparsePacket(arp1);
        analyzer.packetSwitcher(&parsedArp1);
        QCOMPARE(arpSpy.count(), 0);

        pcpp::Packet arp2(64);
        arp2.addLayer(new pcpp::EthLayer(pcpp::MacAddress("aa:bb:cc:dd:ee:99"),
                                         pcpp::MacAddress("ff:ff:ff:ff:ff:ff"),
                                         PCPP_ETHERTYPE_ARP), true);
        arp2.addLayer(new pcpp::ArpLayer(pcpp::ArpReply(
                                         pcpp::MacAddress("aa:bb:cc:dd:ee:99"),
                                         pcpp::IPv4Address("10.0.0.1"),
                                         pcpp::MacAddress("66:77:88:99:aa:bb"),
                                         pcpp::IPv4Address("10.0.0.5"))), true);
        auto parsedArp2 = reparsePacket(arp2);
        analyzer.packetSwitcher(&parsedArp2);
        QCOMPARE(arpSpy.count(), 1);
    }

    void graphAtomicRatesAndConcurrentAccess() {
        Analyzer analyzer;
        analyzer.setInterfaceIpv4("10.0.0.5");
        Graph graph(&analyzer);

        graph.sampleRates(); // baseline
        std::atomic<bool> stop{false};

        std::thread producer([&]() {
            auto pkt = makeTcpPacket("10.0.0.5", 40000, "93.184.216.34", 443,
                                     false, true, false, false);
            for (int i = 0; i < 2000; ++i) {
                graph.onPacketArrives(pkt.getRawPacket(), nullptr, &graph);
            }
            stop.store(true);
        });

        std::thread reader([&]() {
            while (!stop.load()) {
                (void)graph.getServiceStats();
                (void)analyzer.getFlowSnapshot();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });

        producer.join();
        reader.join();

        const auto stats = graph.getServiceStats();
        QCOMPARE(stats.totalPacketCount, uint64_t(2000));
        QCOMPARE(stats.tcpPacketCount, uint64_t(2000));

        ProcessMetrics pm;
        const auto sample = pm.sample();
        QVERIFY(sample.rssMb > 0.0);
    }

    void capabilityFlagDetectionAndBpfValidation() {
        uint64_t capEff = 0;
        const std::string procStatus =
            "Name:\tDita\n"
            "CapPrm:\t0000000000083004\n"
            "CapEff:\t0000000000082004\n"; // bits: 2 (DAC_READ_SEARCH), 13 (NET_RAW), 19 (SYS_PTRACE); missing 12 (NET_ADMIN)
        QVERIFY(DitaCaps::parseCapEffFromProcStatus(procStatus, capEff));

        const CapabilityStatus partial = DitaCaps::evaluateCapabilities(capEff, false, true, 0);
        QVERIFY(partial.hasCaptureAccess());
        QVERIFY(partial.capNetRaw);
        QVERIFY(!partial.capNetAdmin);
        QVERIFY(partial.capDacReadSearch);
        QVERIFY(partial.capSysPtrace);
        const auto missingPartial = DitaCaps::missingFlags(partial);
        QCOMPARE(missingPartial.size(), size_t(1));
        QCOMPARE(QString::fromStdString(missingPartial[0]), QStringLiteral("cap_net_admin"));

        const CapabilityStatus none = DitaCaps::evaluateCapabilities(0, false, false, EPERM);
        QVERIFY(!none.hasCaptureAccess());
        QCOMPARE(DitaCaps::missingFlags(none).size(), size_t(4));
        const std::string report = DitaCaps::formatCapabilityReport(none, "/usr/bin/Dita");
        QVERIFY(report.find("cap_net_raw") != std::string::npos);
        QVERIFY(report.find("/usr/bin/Dita") != std::string::npos);

        std::string bpfErr;
        QVERIFY(DevHandler::validateBpfSyntax("tcp port 443", bpfErr));
        QVERIFY(!DevHandler::validateBpfSyntax("invalid_bpf_keyword === 123", bpfErr));
        QVERIFY(!bpfErr.empty());
    }
};

QTEST_MAIN(TestAnalyzer)
#include "test_analyzer.moc"
