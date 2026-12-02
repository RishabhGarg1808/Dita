#include <QComboBox>
#include <QFontDatabase>

#include "mainwindow.h"
#include "../ui_mainwindow.h"

void MainWindow::initStats() {
    const QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    for (QLabel* lbl : {ui->ifaceNameVal, ui->ifaceIpv4Val, ui->ifaceIpv6Val,
                        ui->ifaceMacVal, ui->ifaceGwVal, ui->ifaceDnsVal,
                        ui->ifaceMtuVal}) {
        lbl->setFont(mono);
        lbl->setTextInteractionFlags(Qt::TextSelectableByMouse);
    }

    auto* dev = DevHandle->getDev();
    if (dev == nullptr) {
        const QString na = QStringLiteral("N/A");
        ui->ifaceNameVal->setText(QStringLiteral("None"));
        ui->ifaceIpv4Val->setText(na);
        ui->ifaceIpv6Val->setText(na);
        ui->ifaceMacVal->setText(na);
        ui->ifaceGwVal->setText(na);
        ui->ifaceDnsVal->setText(na);
        ui->ifaceMtuVal->setText(na);
        return;
    }

    auto orNa = [](const std::string& s) -> QString {
        return s.empty() ? QStringLiteral("N/A") : QString::fromStdString(s);
    };

    QString dnsText = QStringLiteral("N/A");
    const auto dnsServers = dev->getDnsServers();
    if (!dnsServers.empty()) {
        dnsText = QString::fromStdString(dnsServers.at(0).toString());
    }

    ui->ifaceNameVal->setText(orNa(dev->getName()));
    ui->ifaceIpv4Val->setText(orNa(dev->getIPv4Address().toString()));
    ui->ifaceIpv6Val->setText(orNa(dev->getIPv6Address().toString()));
    ui->ifaceMacVal->setText(orNa(dev->getMacAddress().toString()));
    ui->ifaceGwVal->setText(orNa(dev->getDefaultGateway().toString()));
    ui->ifaceDnsVal->setText(dnsText);
    ui->ifaceMtuVal->setText(QString::number(dev->getMtu()));
}

void MainWindow::initDevList() {
    const std::vector<std::string> devList = DevHandle->get_dev_list();
    for (const auto& dev : devList) {
        ui->comboBox->addItem(QString::fromStdString(dev));
    }
}

void MainWindow::getselectedDev() {
    DevHandle->selectDeviceByIndex(ui->comboBox->currentIndex());
}

void MainWindow::reinit() {
    DevHandle->stop_capture();
    if (!DevHandle->selectDeviceByIndex(ui->comboBox->currentIndex())) {
        initStats();
        return;
    }
    if (auto* dev = DevHandle->getDev(); dev != nullptr) {
        analyzer->setInterfaceIpv4(dev->getIPv4Address().toString());
        analyzer->setInterfaceIpv6(dev->getIPv6Address().toString());
    }
    if (!paused_) {
        std::string err;
        if (!DevHandle->start_capture(&err) && !err.empty()) {
            ui->statusLabel->setText(QString::fromStdString("Capture error: " + err));
        }
    }
    initStats();
}
