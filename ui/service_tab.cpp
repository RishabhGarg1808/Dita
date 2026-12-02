#include "mainwindow.h"
#include "../ui_mainwindow.h"
#include "ui/flow_table_model.h"

#include <QApplication>
#include <QClipboard>
#include <QFontDatabase>
#include <QHeaderView>
#include <QMenu>

FlowTableModel::FlowTableModel(QObject* parent) : QAbstractTableModel(parent) {}

int FlowTableModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(flows_.size());
}

int FlowTableModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : ColCount;
}

QString FlowTableModel::formatBytes(uint64_t bytes) {
    if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
        return QString("%1 GB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
    }
    if (bytes >= 1024ULL * 1024ULL) {
        return QString("%1 MB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
    }
    if (bytes >= 1024ULL) {
        return QString("%1 KB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    }
    return QString("%1 B").arg(bytes);
}

QString FlowTableModel::formatEndpoint(const std::string& ip, uint16_t port) {
    if (port == 0) {
        return QString::fromStdString(ip);
    }
    return QString("%1:%2").arg(QString::fromStdString(ip)).arg(port);
}

QString FlowTableModel::identityFor(const FlowSnapshot& f) {
    return QString("%1|%2:%3|%4:%5")
        .arg(QString::fromStdString(f.protocol))
        .arg(QString::fromStdString(f.srcIp))
        .arg(f.srcPort)
        .arg(QString::fromStdString(f.dstIp))
        .arg(f.dstPort);
}

const FlowSnapshot* FlowTableModel::flowAt(int row) const {
    if (row < 0 || static_cast<size_t>(row) >= flows_.size()) {
        return nullptr;
    }
    return &flows_[static_cast<size_t>(row)];
}

int FlowTableModel::findRowByIdentity(const QString& id) const {
    if (id.isEmpty()) {
        return -1;
    }
    for (size_t i = 0; i < flows_.size(); ++i) {
        if (identityFor(flows_[i]) == id) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

void FlowTableModel::setThemeMode(ThemeMode mode) {
    theme_ = mode;
    if (!flows_.empty()) {
        emit dataChanged(index(0, 0), index(rowCount() - 1, ColCount - 1),
                         {Qt::ForegroundRole, Qt::DecorationRole});
    }
}

QVariant FlowTableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 ||
        static_cast<size_t>(index.row()) >= flows_.size()) {
        return {};
    }
    const FlowSnapshot& f = flows_[static_cast<size_t>(index.row())];

    if (role == IdentityRole) {
        return identityFor(f);
    }

    if (role == Qt::TextAlignmentRole) {
        if (index.column() == ColPackets || index.column() == ColBytes) {
            return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
        }
        return static_cast<int>(Qt::AlignLeft | Qt::AlignVCenter);
    }

    if (role == Qt::FontRole) {
        if (index.column() == ColSource || index.column() == ColDest ||
            index.column() == ColPackets || index.column() == ColBytes) {
            return QFontDatabase::systemFont(QFontDatabase::FixedFont);
        }
        return {};
    }

    if (role == Qt::DecorationRole && index.column() == ColProto) {
        const QString proto = QString::fromStdString(f.l7Protocol.empty() ? f.protocol : f.l7Protocol);
        return DitaTheme::makeColorDotIcon(DitaTheme::protocolColorForName(proto, theme_), true, 8);
    }

    if (role == Qt::ForegroundRole) {
        if (index.column() == ColState) {
            const QString hex = DitaTheme::stateColorHex(QString::fromStdString(f.state), theme_);
            if (!hex.isEmpty()) {
                return QColor(hex);
            }
        } else if (index.column() == ColDir) {
            const QString hex = DitaTheme::directionColorHex(QString::fromStdString(f.direction), theme_);
            if (!hex.isEmpty()) {
                return QColor(hex);
            }
        }
        return {};
    }

    if (role == SortRole) {
        switch (index.column()) {
            case ColProto:
                return QString::fromStdString(f.l7Protocol.empty() ? f.protocol : f.l7Protocol);
            case ColDir:
                return QString::fromStdString(f.direction);
            case ColSource:
                return formatEndpoint(f.srcIp, f.srcPort);
            case ColDest:
                return formatEndpoint(f.dstIp, f.dstPort);
            case ColState:
                return QString::fromStdString(f.state);
            case ColPackets:
                return static_cast<qulonglong>(f.packets);
            case ColBytes:
                return static_cast<qulonglong>(f.bytes);
            case ColInspection:
                return QString::fromStdString(f.l7Detail);
            default:
                return {};
        }
    }

    if (role != Qt::DisplayRole && role != Qt::ToolTipRole) {
        return {};
    }

    switch (index.column()) {
        case ColProto:
            return QString::fromStdString(f.l7Protocol.empty() ? f.protocol : f.l7Protocol);
        case ColDir:
            return QString::fromStdString(f.direction);
        case ColSource:
            return formatEndpoint(f.srcIp, f.srcPort);
        case ColDest:
            return formatEndpoint(f.dstIp, f.dstPort);
        case ColState:
            return QString::fromStdString(f.state);
        case ColPackets:
            return static_cast<qulonglong>(f.packets);
        case ColBytes:
            return formatBytes(f.bytes);
        case ColInspection:
            return QString::fromStdString(f.l7Detail);
        default:
            return {};
    }
}

QVariant FlowTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return {};
    }
    switch (section) {
        case ColProto:
            return QStringLiteral("Proto");
        case ColDir:
            return QStringLiteral("Dir");
        case ColSource:
            return QStringLiteral("Source");
        case ColDest:
            return QStringLiteral("Destination");
        case ColState:
            return QStringLiteral("State");
        case ColPackets:
            return QStringLiteral("Pkts");
        case ColBytes:
            return QStringLiteral("Bytes");
        case ColInspection:
            return QStringLiteral("Inspection");
        default:
            return {};
    }
}

void FlowTableModel::setFlows(std::vector<FlowSnapshot>&& flows) {
    beginResetModel();
    flows_ = std::move(flows);
    endResetModel();
}

void FlowTableModel::clear() {
    beginResetModel();
    flows_.clear();
    endResetModel();
}

FlowFilterProxyModel::FlowFilterProxyModel(QObject* parent)
    : QSortFilterProxyModel(parent) {
    setSortRole(FlowTableModel::SortRole);
}

void FlowFilterProxyModel::setSearchText(const QString& text) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    search_ = text.trimmed();
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    search_ = text.trimmed();
    invalidateFilter();
#endif
}

void FlowFilterProxyModel::setProtocolFilter(const QString& proto) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    protocolFilter_ = (proto == QStringLiteral("All")) ? QString() : proto;
    endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
    protocolFilter_ = (proto == QStringLiteral("All")) ? QString() : proto;
    invalidateFilter();
#endif
}

bool FlowFilterProxyModel::filterAcceptsRow(int sourceRow, const QModelIndex& sourceParent) const {
    const auto* m = qobject_cast<const FlowTableModel*>(sourceModel());
    if (m == nullptr) {
        return true;
    }

    if (!protocolFilter_.isEmpty()) {
        const FlowSnapshot* f = m->flowAt(sourceRow);
        if (f == nullptr) {
            return false;
        }
        const QString l4 = QString::fromStdString(f->protocol);
        const QString l7 = QString::fromStdString(f->l7Protocol);
        const bool matchesProto =
            (l4.compare(protocolFilter_, Qt::CaseInsensitive) == 0) ||
            (l7.compare(protocolFilter_, Qt::CaseInsensitive) == 0) ||
            (protocolFilter_ == QStringLiteral("ICMP") &&
             (l4 == QStringLiteral("ICMPv6") || l7 == QStringLiteral("ICMPv6")));
        if (!matchesProto) {
            return false;
        }
    }

    if (search_.isEmpty()) {
        return true;
    }

    for (int col = 0; col < FlowTableModel::ColCount; ++col) {
        const QString cell = m->data(m->index(sourceRow, col, sourceParent), Qt::DisplayRole).toString();
        if (cell.contains(search_, Qt::CaseInsensitive)) {
            return true;
        }
    }
    return false;
}

void MainWindow::initService() {
    flowModel = new FlowTableModel(this);
    flowModel->setThemeMode(themeMode_);
    flowProxy = new FlowFilterProxyModel(this);
    flowProxy->setSourceModel(flowModel);

    ui->flowTable->setModel(flowProxy);
    ui->flowTable->setSortingEnabled(true);
    ui->flowTable->sortByColumn(FlowTableModel::ColBytes, Qt::DescendingOrder);
    ui->flowTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ui->flowTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    ui->flowTable->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->flowTable->setAlternatingRowColors(true);
    ui->flowTable->verticalHeader()->setVisible(false);
    ui->flowTable->verticalHeader()->setDefaultSectionSize(24);
    ui->flowTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    ui->flowTable->horizontalHeader()->setStretchLastSection(true);
    ui->flowTable->setColumnWidth(FlowTableModel::ColProto, 74);
    ui->flowTable->setColumnWidth(FlowTableModel::ColDir, 44);
    ui->flowTable->setColumnWidth(FlowTableModel::ColSource, 165);
    ui->flowTable->setColumnWidth(FlowTableModel::ColDest, 165);
    ui->flowTable->setColumnWidth(FlowTableModel::ColState, 96);
    ui->flowTable->setColumnWidth(FlowTableModel::ColPackets, 64);
    ui->flowTable->setColumnWidth(FlowTableModel::ColBytes, 78);
    ui->flowTable->setContextMenuPolicy(Qt::CustomContextMenu);

    ui->flowDetailLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));

    connect(ui->flowFilterEdit, &QLineEdit::textChanged,
            flowProxy, &FlowFilterProxyModel::setSearchText);
    connect(ui->flowTable->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, &MainWindow::updateSelectedFlowDetail);
    connect(ui->flowTable, &QTableView::customContextMenuRequested,
            this, &MainWindow::showFlowContextMenu);
}

void MainWindow::updateSelectedFlowDetail() {
    const QModelIndex proxyIdx = ui->flowTable->currentIndex();
    if (!proxyIdx.isValid()) {
        ui->flowDetailLabel->setText(QStringLiteral("Select a flow to inspect full metadata (right-click for actions)."));
        return;
    }
    const QModelIndex srcIdx = flowProxy->mapToSource(proxyIdx);
    const FlowSnapshot* f = flowModel->flowAt(srcIdx.row());
    if (f == nullptr) {
        return;
    }
    selectedFlowIdentity_ = FlowTableModel::identityFor(*f);
    const QString proto = QString::fromStdString(f->l7Protocol.empty() ? f->protocol : f->l7Protocol);
    const QString detail = f->l7Detail.empty() ? QStringLiteral("-") : QString::fromStdString(f->l7Detail);
    ui->flowDetailLabel->setText(
        QString("[%1 %2] %3:%4 -> %5:%6 | %7 | %8 pkts | %9")
            .arg(proto,
                 QString::fromStdString(f->direction),
                 QString::fromStdString(f->srcIp))
            .arg(f->srcPort)
            .arg(QString::fromStdString(f->dstIp))
            .arg(f->dstPort)
            .arg(QString::fromStdString(f->state))
            .arg(f->packets)
            .arg(detail));
}

void MainWindow::showFlowContextMenu(const QPoint& pos) {
    const QModelIndex proxyIdx = ui->flowTable->indexAt(pos);
    if (!proxyIdx.isValid()) {
        return;
    }
    const QModelIndex srcIdx = flowProxy->mapToSource(proxyIdx);
    const FlowSnapshot* f = flowModel->flowAt(srcIdx.row());
    if (f == nullptr) {
        return;
    }

    const QString srcIp = QString::fromStdString(f->srcIp);
    const QString dstIp = QString::fromStdString(f->dstIp);
    const QString detail = QString::fromStdString(f->l7Detail);

    QMenu menu(this);
    QAction* copySrc = menu.addAction(QString("Copy Source IP (%1)").arg(srcIp));
    QAction* copyDst = menu.addAction(QString("Copy Destination IP (%1)").arg(dstIp));
    QAction* copyDetail = nullptr;
    if (!detail.isEmpty()) {
        copyDetail = menu.addAction(QStringLiteral("Copy Inspection Detail"));
    }
    menu.addSeparator();
    QAction* filterSrc = menu.addAction(QString("BPF Filter: host %1").arg(srcIp));
    QAction* filterDst = menu.addAction(QString("BPF Filter: host %1").arg(dstIp));

    QAction* chosen = menu.exec(ui->flowTable->viewport()->mapToGlobal(pos));
    if (chosen == nullptr) {
        return;
    }
    if (chosen == copySrc) {
        QApplication::clipboard()->setText(srcIp);
    } else if (chosen == copyDst) {
        QApplication::clipboard()->setText(dstIp);
    } else if (copyDetail != nullptr && chosen == copyDetail) {
        QApplication::clipboard()->setText(detail);
    } else if (chosen == filterSrc) {
        ui->bpfFilterEdit->setText(QString("host %1").arg(srcIp));
        applyBpfFilter();
    } else if (chosen == filterDst) {
        ui->bpfFilterEdit->setText(QString("host %1").arg(dstIp));
        applyBpfFilter();
    }
}

void MainWindow::updateServiceStats() {
    QString prevId = selectedFlowIdentity_;
    if (ui->flowTable->currentIndex().isValid()) {
        const QModelIndex srcIdx = flowProxy->mapToSource(ui->flowTable->currentIndex());
        if (const FlowSnapshot* cur = flowModel->flowAt(srcIdx.row())) {
            prevId = FlowTableModel::identityFor(*cur);
        }
    }

    flowModel->setFlows(analyzer->getFlowSnapshot());
    ui->flowCountLabel->setText(QString("%1 flows").arg(flowProxy->rowCount()));

    if (!prevId.isEmpty()) {
        const int srcRow = flowModel->findRowByIdentity(prevId);
        if (srcRow >= 0) {
            const QModelIndex proxyIdx = flowProxy->mapFromSource(flowModel->index(srcRow, 0));
            if (proxyIdx.isValid()) {
                ui->flowTable->selectionModel()->setCurrentIndex(
                    proxyIdx,
                    QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            }
        }
    }
}
