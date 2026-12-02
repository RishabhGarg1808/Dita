#include <QtTest/QtTest>
#include <QSortFilterProxyModel>
#include <chrono>
#include <thread>

#include "Graph/Graph.h"
#include "core/analyzer/Analyzer.h"
#include "mainwindow.h"
#include "pcapplusplus/EthLayer.h"
#include "pcapplusplus/IPv4Layer.h"
#include "pcapplusplus/Packet.h"
#include "pcapplusplus/PayloadLayer.h"
#include "pcapplusplus/TcpLayer.h"
#include "ui/TrafficChartWidget.h"
#include "ui/flow_table_model.h"
#include "ui/netutil_tab.h"

class TestUiModels : public QObject {
    Q_OBJECT

private slots:
    void graphPerProtocolByteRates() {
        Analyzer analyzer;
        Graph graph(&analyzer);
        graph.sampleRates();

        pcpp::Packet pkt(256);
        pkt.addLayer(new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                        pcpp::MacAddress("66:77:88:99:aa:bb"),
                                        PCPP_ETHERTYPE_IP), true);
        pkt.addLayer(new pcpp::IPv4Layer(pcpp::IPv4Address("10.0.0.5"),
                                         pcpp::IPv4Address("93.184.216.34")), true);
        pkt.addLayer(new pcpp::TcpLayer(50000, 443), true);
        static const uint8_t payload[100] = {0x42};
        pkt.addLayer(new pcpp::PayloadLayer(payload, sizeof(payload)), true);
        pkt.computeCalculateFields();

        for (int i = 0; i < 10; ++i) {
            graph.onPacketArrives(pkt.getRawPacket(), nullptr, &graph);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        const auto rates = graph.sampleRates();
        QVERIFY(rates.tcp > 0.0);
        QVERIFY(rates.tcpBps > 0.0);
        QVERIFY(rates.bytesPerSec >= rates.tcpBps);
    }

    void flowTableNumericSortingAndFiltering() {
        FlowTableModel model;
        FlowFilterProxyModel proxy;
        proxy.setSourceModel(&model);

        FlowSnapshot small;
        small.protocol = "TCP";
        small.l7Protocol = "HTTP";
        small.direction = "OUT";
        small.srcIp = "10.0.0.5";
        small.srcPort = 50001;
        small.dstIp = "93.184.216.34";
        small.dstPort = 80;
        small.state = "ESTABLISHED";
        small.packets = 5;
        small.bytes = 900; // "900 B" sorts after "10.0 KB" alphabetically, must sort BEFORE numerically
        small.l7Detail = "GET /health";

        FlowSnapshot large;
        large.protocol = "TCP";
        large.l7Protocol = "TLS";
        large.direction = "OUT";
        large.srcIp = "10.0.0.5";
        large.srcPort = 50002;
        large.dstIp = "140.82.121.6";
        large.dstPort = 443;
        large.state = "ESTABLISHED";
        large.packets = 120;
        large.bytes = 10240; // "10.0 KB"
        large.l7Detail = "SNI: api.github.com (TLS 1.3)";

        std::vector<FlowSnapshot> rows = {small, large};
        model.setFlows(std::move(rows));

        proxy.sort(FlowTableModel::ColBytes, Qt::DescendingOrder);
        QCOMPARE(proxy.rowCount(), 2);
        QCOMPARE(proxy.data(proxy.index(0, FlowTableModel::ColProto)).toString(), QString("TLS"));
        QCOMPARE(proxy.data(proxy.index(1, FlowTableModel::ColProto)).toString(), QString("HTTP"));

        proxy.setProtocolFilter(QStringLiteral("TLS"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.data(proxy.index(0, FlowTableModel::ColProto)).toString(), QString("TLS"));

        proxy.setProtocolFilter(QStringLiteral("All"));
        proxy.setSearchText(QStringLiteral("github"));
        QCOMPARE(proxy.rowCount(), 1);
    }

    void netUtilNumericSortingAndChartWidget() {
        NetUtilTableModel netModel;
        QSortFilterProxyModel proxy;
        proxy.setSourceModel(&netModel);
        proxy.setSortRole(NetUtilTableModel::SortRole);

        NetUtilRow r1{101, 1000, "rishabh", "curl", "wlan0", 1.5, 9.0};
        NetUtilRow r2{202, 1000, "rishabh", "firefox", "wlan0", 4.0, 250.0};
        QVector<NetUtilRow> rows = {r1, r2};
        netModel.setRows(std::move(rows), 1.0, QStringLiteral(" KB/s"));

        proxy.sort(NetUtilTableModel::ColReceived, Qt::DescendingOrder);
        QCOMPARE(proxy.data(proxy.index(0, NetUtilTableModel::ColProgram)).toString(), QString("firefox"));
        QCOMPARE(netModel.findRowByPid(202), 1);

        TrafficChartWidget chart;
        Graph::ServiceRates rates;
        rates.tcp = 42.0;
        rates.tcpBps = 4096.0;
        chart.appendSample(rates);
        chart.applyTheme(ThemeMode::Light);
        chart.applyTheme(ThemeMode::Dark);
        chart.clear();
    }

    void mainWindowConstructAndResizeForHyprland() {
        MainWindow w;
        QVERIFY(w.minimumWidth() <= 480);
        QVERIFY(w.minimumHeight() <= 360);
        w.resize(500, 380);
        w.show();
        QTest::qWait(50);
    }
};

QTEST_MAIN(TestUiModels)
#include "test_ui_models.moc"
