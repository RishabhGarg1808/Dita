#include "mainwindow.h"

#include <QApplication>
#include <QButtonGroup>
#include <QFontDatabase>
#include <QKeyEvent>
#include <QMessageBox>
#include <QSettings>
#include <QShortcut>
#include <QStyle>

#include "ui_mainwindow.h"

MainWindow::MainWindow(const DitaLaunchOptions& opts, QWidget* parent)
    : QWidget(parent),
      ui(new Ui::MainWindow),
      analyzer(std::make_unique<Analyzer>()),
      graph(std::make_unique<Graph>(analyzer.get())),
      DevHandle(std::make_unique<DevHandler>(graph.get())),
      capStatus_(opts.capStatus) {
    ui->setupUi(this);

    if (!capStatus_.hasCaptureAccess() && !capStatus_.isRoot) {
        capStatus_ = DitaCaps::queryProcessCapabilities();
    }

    QSettings settings;
    if (opts.hasThemeOverride) {
        themeMode_ = opts.themeMode;
    } else {
        const int savedTheme = settings.value(QStringLiteral("ui/theme"),
                                              static_cast<int>(ThemeMode::Dark)).toInt();
        themeMode_ = (savedTheme == static_cast<int>(ThemeMode::Light))
                         ? ThemeMode::Light
                         : ThemeMode::Dark;
    }

    ui->statusLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    ui->bpfFilterEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    ui->themeBtn->setText(themeMode_ == ThemeMode::Dark
                              ? QStringLiteral("Dark")
                              : QStringLiteral("Light"));
    ui->themeBtn->setToolTip(themeMode_ == ThemeMode::Dark
                                 ? QStringLiteral("Switch to Light mode")
                                 : QStringLiteral("Switch to Dark mode"));

    DevHandle->setPromiscuous(opts.promiscuous);
    initDevList();
    if (!opts.interfaceName.isEmpty()) {
        const int idx = ui->comboBox->findText(opts.interfaceName);
        if (idx >= 0) {
            ui->comboBox->blockSignals(true);
            ui->comboBox->setCurrentIndex(idx);
            ui->comboBox->blockSignals(false);
        }
    }
    getselectedDev();

    if (!opts.bpfFilter.isEmpty()) {
        ui->bpfFilterEdit->setText(opts.bpfFilter);
        std::string bpfErr;
        if (DevHandle->setBpfFilter(opts.bpfFilter.toStdString(), bpfErr)) {
            setBpfVisualState(QStringLiteral("valid"));
        } else {
            setBpfVisualState(QStringLiteral("invalid"));
        }
    }

    if (auto* dev = DevHandle->getDev(); dev != nullptr) {
        analyzer->setInterfaceIpv4(dev->getIPv4Address().toString());
        analyzer->setInterfaceIpv6(dev->getIPv6Address().toString());
    }

    std::string capErr;
    if (!DevHandle->start_capture(&capErr) && !capErr.empty()) {
        ui->statusLabel->setText(QString::fromStdString("Capture unavailable: " + capErr));
    }

    initService();
    setupProtoChips();
    initNetUtil();

    auto joinMissing = [](const std::vector<std::string>& flags) -> QString {
        QStringList list;
        for (const auto& f : flags) {
            list << QString::fromStdString(f);
        }
        return list.join(QStringLiteral(", "));
    };

    nethogs = std::make_unique<Nethogs>();
    if (nethogs->isAvailable()) {
        connect(nethogs.get(), &Nethogs::updateNetUtilSignal,
                this, &MainWindow::updateNetUtil);
        nethogs->start();

        const auto missingProc = DitaCaps::missingProcessFlags(capStatus_);
        if (!missingProc.empty()) {
            ui->netHintLabel->setText(
                QString("Process table limited to your user (missing: %1).")
                    .arg(joinMissing(missingProc)));
            ui->netHintLabel->setVisible(true);
        } else {
            ui->netHintLabel->setVisible(false);
        }
    } else {
        const auto missing = DitaCaps::missingFlags(capStatus_);
        const QString reason = missing.empty()
                                   ? QStringLiteral("check permissions")
                                   : QString("missing: %1").arg(joinMissing(missing));
        ui->netHintLabel->setText(
            QString("Per-process socket attribution disabled (%1).").arg(reason));
        ui->netHintLabel->setVisible(true);
    }

    initStats();
    ui->chartWidget->applyTheme(themeMode_);

    auto* viewGroup = new QButtonGroup(this);
    viewGroup->setExclusive(true);
    viewGroup->addButton(ui->viewSplitBtn, ViewSplit);
    viewGroup->addButton(ui->viewFlowsBtn, ViewFlows);
    viewGroup->addButton(ui->viewProcsBtn, ViewProcs);
    connect(viewGroup, &QButtonGroup::idClicked, this, &MainWindow::setViewMode);

    loadUiState();
    setupShortcuts();
    qApp->installEventFilter(this);

    timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &MainWindow::onTick);
    timer->start(1000);

    connect(ui->comboBox, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &MainWindow::reinit);
    connect(ui->applyFilterBtn, &QPushButton::clicked,
            this, &MainWindow::applyBpfFilter);
    connect(ui->bpfFilterEdit, &QLineEdit::returnPressed,
            this, &MainWindow::applyBpfFilter);
    connect(ui->clearFilterBtn, &QPushButton::clicked,
            this, &MainWindow::clearBpfFilter);
    connect(ui->pauseBtn, &QPushButton::toggled,
            this, &MainWindow::togglePause);
    connect(ui->resetBtn, &QPushButton::clicked,
            this, &MainWindow::resetStats);
    connect(ui->themeBtn, &QPushButton::clicked,
            this, &MainWindow::toggleTheme);
    connect(ui->clearAlertsBtn, &QPushButton::clicked,
            this, &MainWindow::clearAlerts);

    connect(ui->Alerts_list, &QListWidget::itemDoubleClicked, this, [this](QListWidgetItem* item) {
        if (item == nullptr) {
            return;
        }
        const QString sourceIp = item->data(Qt::UserRole + 1).toString();
        if (!sourceIp.isEmpty()) {
            ui->flowFilterEdit->setText(sourceIp);
            if (ui->viewProcsBtn->isChecked()) {
                ui->viewSplitBtn->click();
            }
        }
    });

    connect(analyzer.get(), &Analyzer::emit_icmp,
            this, &MainWindow::updateAlertsTabPing);
    connect(analyzer.get(), &Analyzer::emit_ssh,
            this, &MainWindow::updateAlertsTabSSH);
    connect(analyzer.get(), &Analyzer::emit_arp,
            this, &MainWindow::updateAlertsTabArp);
}

MainWindow::~MainWindow() {
    saveUiState();
    if (qApp != nullptr) {
        qApp->removeEventFilter(this);
    }
    if (timer != nullptr) {
        timer->stop();
    }
    if (DevHandle) {
        DevHandle->stop_capture();
    }
    if (nethogs) {
        nethogs->stop();
        nethogs.reset();
    }
    DevHandle.reset();
    graph.reset();
    analyzer.reset();
    delete ui;
}

void MainWindow::setupProtoChips() {
    auto* chipGroup = new QButtonGroup(this);
    chipGroup->setExclusive(true);
    for (QPushButton* btn : {ui->protoChipAll, ui->protoChipTcp, ui->protoChipUdp,
                             ui->protoChipTls, ui->protoChipDns, ui->protoChipHttp,
                             ui->protoChipSsh, ui->protoChipIcmp}) {
        chipGroup->addButton(btn);
    }
    connect(chipGroup, QOverload<QAbstractButton*>::of(&QButtonGroup::buttonClicked),
            this, [this](QAbstractButton* btn) {
                if (btn != nullptr && flowProxy != nullptr) {
                    flowProxy->setProtocolFilter(btn->text());
                    ui->flowCountLabel->setText(QString("%1 flows").arg(flowProxy->rowCount()));
                }
            });
}

void MainWindow::setupShortcuts() {
    auto bindKey = [this](const QKeySequence& seq, auto fn) {
        auto* sc = new QShortcut(seq, this);
        sc->setContext(Qt::WindowShortcut);
        connect(sc, &QShortcut::activated, this, fn);
    };

    bindKey(QKeySequence::Find, [this]() {
        ui->flowFilterEdit->setFocus();
        ui->flowFilterEdit->selectAll();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+L")), [this]() {
        ui->bpfFilterEdit->setFocus();
        ui->bpfFilterEdit->selectAll();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+P")), [this]() {
        ui->pauseBtn->toggle();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+R")), [this]() {
        resetStats();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+1")), [this]() {
        ui->viewSplitBtn->click();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+2")), [this]() {
        ui->viewFlowsBtn->click();
    });
    bindKey(QKeySequence(QStringLiteral("Ctrl+3")), [this]() {
        ui->viewProcsBtn->click();
    });
    bindKey(QKeySequence(Qt::Key_Escape), [this]() {
        if (ui->flowFilterEdit->hasFocus() && !ui->flowFilterEdit->text().isEmpty()) {
            ui->flowFilterEdit->clear();
        }
        ui->flowTable->setFocus();
    });
    bindKey(QKeySequence::Quit, [this]() {
        close();
    });
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if (event->type() == QEvent::KeyPress && isActiveWindow()) {
        auto* ke = static_cast<QKeyEvent*>(event);
        QWidget* fw = QApplication::focusWidget();
        const bool typingInField = (qobject_cast<QLineEdit*>(fw) != nullptr) ||
                                   (qobject_cast<QComboBox*>(fw) != nullptr);
        if (!typingInField && ke->modifiers() == Qt::NoModifier) {
            if (ke->key() == Qt::Key_Slash) {
                ui->flowFilterEdit->setFocus();
                ui->flowFilterEdit->selectAll();
                return true;
            }
            if (ke->key() == Qt::Key_Space && qobject_cast<QPushButton*>(fw) == nullptr) {
                ui->pauseBtn->toggle();
                return true;
            }
        }
    }
    return QWidget::eventFilter(watched, event);
}

void MainWindow::onTick() {
    analyzer->cleanupDeadConnections();
    if (!paused_) {
        // Sample once per tick so both the chart and telemetry bar observe the exact same rates.
        const Graph::ServiceRates rates = graph->sampleRates();
        ui->chartWidget->appendSample(rates);
        updateServiceStats();
        updateTelemetryBar(rates);
    }
}

void MainWindow::setBpfVisualState(const QString& state) {
    ui->bpfFilterEdit->setProperty("filterState", state);
    ui->bpfFilterEdit->style()->unpolish(ui->bpfFilterEdit);
    ui->bpfFilterEdit->style()->polish(ui->bpfFilterEdit);
}

void MainWindow::applyBpfFilter() {
    const std::string expr = ui->bpfFilterEdit->text().trimmed().toStdString();
    std::string err;
    if (!DevHandle->setBpfFilter(expr, err)) {
        setBpfVisualState(QStringLiteral("invalid"));
        QMessageBox::warning(this, QStringLiteral("Invalid BPF Filter"), QString::fromStdString(err));
        return;
    }
    setBpfVisualState(expr.empty() ? QString() : QStringLiteral("valid"));
    updateTelemetryBar(Graph::ServiceRates{});
}

void MainWindow::clearBpfFilter() {
    ui->bpfFilterEdit->clear();
    std::string err;
    DevHandle->setBpfFilter("", err);
    setBpfVisualState(QString());
    updateTelemetryBar(Graph::ServiceRates{});
}

void MainWindow::togglePause(bool paused) {
    paused_ = paused;
    ui->pauseBtn->setText(paused ? QStringLiteral("Resume") : QStringLiteral("Pause"));
    if (paused) {
        DevHandle->stop_capture();
    } else {
        std::string err;
        if (!DevHandle->start_capture(&err) && !err.empty()) {
            ui->statusLabel->setText(QString::fromStdString("Capture error: " + err));
        }
    }
}

void MainWindow::resetStats() {
    graph->reset();
    analyzer->reset();
    flowModel->clear();
    ui->flowCountLabel->setText(QStringLiteral("0 flows"));
    ui->chartWidget->clear();
    clearAlerts();
    selectedFlowIdentity_.clear();
    updateSelectedFlowDetail();
    updateTelemetryBar(Graph::ServiceRates{});
}

void MainWindow::toggleTheme() {
    themeMode_ = (themeMode_ == ThemeMode::Dark) ? ThemeMode::Light : ThemeMode::Dark;
    ui->themeBtn->setText(themeMode_ == ThemeMode::Dark
                              ? QStringLiteral("Dark")
                              : QStringLiteral("Light"));
    ui->themeBtn->setToolTip(themeMode_ == ThemeMode::Dark
                                 ? QStringLiteral("Switch to Light mode")
                                 : QStringLiteral("Switch to Dark mode"));

    DitaTheme::applyAppTheme(qApp, themeMode_);
    ui->chartWidget->applyTheme(themeMode_);
    if (flowModel != nullptr) {
        flowModel->setThemeMode(themeMode_);
    }
    refreshAlertColors();

    QSettings settings;
    settings.setValue(QStringLiteral("ui/theme"), static_cast<int>(themeMode_));
}

void MainWindow::setViewMode(int mode) {
    switch (mode) {
        case ViewFlows:
            ui->flowsCard->setVisible(true);
            ui->procsCard->setVisible(false);
            break;
        case ViewProcs:
            ui->flowsCard->setVisible(false);
            ui->procsCard->setVisible(true);
            break;
        case ViewSplit:
        default:
            ui->flowsCard->setVisible(true);
            ui->procsCard->setVisible(true);
            break;
    }
}

void MainWindow::loadUiState() {
    QSettings settings;
    if (settings.contains(QStringLiteral("ui/geometry"))) {
        restoreGeometry(settings.value(QStringLiteral("ui/geometry")).toByteArray());
    }
    if (settings.contains(QStringLiteral("ui/mainSplitter"))) {
        ui->mainSplitter->restoreState(settings.value(QStringLiteral("ui/mainSplitter")).toByteArray());
    } else {
        ui->mainSplitter->setSizes({320, 380});
    }
    if (settings.contains(QStringLiteral("ui/topSplitter"))) {
        ui->topSplitter->restoreState(settings.value(QStringLiteral("ui/topSplitter")).toByteArray());
    } else {
        ui->topSplitter->setSizes({900, 340});
    }
    if (settings.contains(QStringLiteral("ui/bottomSplitter"))) {
        ui->bottomSplitter->restoreState(settings.value(QStringLiteral("ui/bottomSplitter")).toByteArray());
    } else {
        ui->bottomSplitter->setSizes({760, 480});
    }
}

void MainWindow::saveUiState() const {
    QSettings settings;
    settings.setValue(QStringLiteral("ui/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("ui/mainSplitter"), ui->mainSplitter->saveState());
    settings.setValue(QStringLiteral("ui/topSplitter"), ui->topSplitter->saveState());
    settings.setValue(QStringLiteral("ui/bottomSplitter"), ui->bottomSplitter->saveState());
}

void MainWindow::updateTelemetryBar(const Graph::ServiceRates& rates) {
    const CaptureStatsSnapshot pcapStats = DevHandle->getCaptureStats();
    const Graph::ServiceStats svc = graph->getServiceStats();
    const ProcessResourceSample proc = processMetrics_.sample();

    const uint64_t totalDrops = pcapStats.packetsDrop + pcapStats.packetsDropByInterface;
    const double dropPct = (pcapStats.packetsRecv + totalDrops) > 0
                               ? (100.0 * static_cast<double>(totalDrops) /
                                  static_cast<double>(pcapStats.packetsRecv + totalDrops))
                               : 0.0;

    QString rateText;
    if (rates.bytesPerSec >= 1024.0 * 1024.0) {
        rateText = QString("%1 MB/s").arg(rates.bytesPerSec / (1024.0 * 1024.0), 0, 'f', 2);
    } else {
        rateText = QString("%1 KB/s").arg(rates.bytesPerSec / 1024.0, 0, 'f', 1);
    }

    const QString filterSuffix = DevHandle->bpfFilter().empty()
                                     ? QString()
                                     : QString(" | BPF: %1").arg(
                                           QString::fromStdString(DevHandle->bpfFilter()));
    const QString modeSuffix = DevHandle->fellBackToNonPromiscuous()
                                   ? QStringLiteral(" | Mode: non-promisc (missing cap_net_admin)")
                                   : QString();

    ui->statusLabel->setText(
        QString("Captured: %1 pkts | Drops: %2 (%3%) | Flows: %4 | Rate: %5 pps (%6) | CPU: %7% | RSS: %8 MB%9%10")
            .arg(svc.totalPacketCount)
            .arg(totalDrops)
            .arg(dropPct, 0, 'f', 2)
            .arg(analyzer->activeFlowCount())
            .arg(rates.total, 0, 'f', 1)
            .arg(rateText)
            .arg(proc.cpuPercent, 0, 'f', 1)
            .arg(proc.rssMb, 0, 'f', 1)
            .arg(filterSuffix, modeSuffix));
}
