#include "netutil_tab.h"

#include <QFontDatabase>
#include <QHeaderView>
#include <QTableView>
#include <algorithm>
#include <cassert>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <iostream>
#include <pwd.h>
#include <unistd.h>

#include "core/nethogs/src/cui.h"
#include "core/nethogs/src/nethogs.cpp"
#include "mainwindow.h"
#include "../ui_mainwindow.h"

static std::pair<int, int> self_pipe = std::make_pair(-1, -1);
static std::atomic<bool> g_nethogs_quit{false};

void quit_cb(int /* i */) {
    if (self_pipe.second != -1) {
        const ssize_t ignored = write(self_pipe.second, "x", 1);
        (void)ignored;
    }
    g_nethogs_quit.store(true, std::memory_order_release);
}

void forceExit(bool success, const char* msg, ...) {
    if ((!tracemode) && (!DEBUG)) {
        exit_ui();
    }

    va_list argp;
    va_start(argp, msg);
    vfprintf(stderr, msg, argp);
    va_end(argp);
    std::cerr << std::endl;

    if (success)
        exit(EXIT_SUCCESS);
    else
        exit(EXIT_FAILURE);
}

std::list<handle> handles;

static std::string resolveUsernameStd(uid_t uid) {
    struct passwd pwd{};
    struct passwd* result = nullptr;
    char buf[1024];
    if (getpwuid_r(uid, &pwd, buf, sizeof(buf), &result) == 0 && result != nullptr &&
        pwd.pw_name != nullptr) {
        return std::string(pwd.pw_name);
    }
    return std::to_string(uid);
}

NetUtilTableModel::NetUtilTableModel(QObject* parent) : QAbstractTableModel(parent) {}

int NetUtilTableModel::rowCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : static_cast<int>(rows_.size());
}

int NetUtilTableModel::columnCount(const QModelIndex& parent) const {
    return parent.isValid() ? 0 : ColCount;
}

QVariant NetUtilTableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid() || index.row() < 0 || index.row() >= rows_.size()) {
        return {};
    }
    const NetUtilRow& r = rows_.at(index.row());

    if (role == Qt::TextAlignmentRole) {
        if (index.column() == ColPid || index.column() == ColSent || index.column() == ColReceived) {
            return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
        }
        return static_cast<int>(Qt::AlignLeft | Qt::AlignVCenter);
    }

    if (role == Qt::FontRole) {
        if (index.column() == ColPid || index.column() == ColSent || index.column() == ColReceived) {
            return QFontDatabase::systemFont(QFontDatabase::FixedFont);
        }
        return {};
    }

    if (role == SortRole) {
        switch (index.column()) {
            case ColPid:
                return static_cast<qlonglong>(r.pid);
            case ColUser:
                return QString::fromStdString(r.user);
            case ColProgram:
                return QString::fromStdString(r.name);
            case ColDevice:
                return QString::fromStdString(r.device);
            case ColSent:
                return r.sentKbps;
            case ColReceived:
                return r.recvKbps;
            default:
                return {};
        }
    }

    if (role != Qt::DisplayRole && role != Qt::ToolTipRole) {
        return {};
    }

    switch (index.column()) {
        case ColPid:
            return static_cast<qlonglong>(r.pid);
        case ColUser:
            return QString::fromStdString(r.user);
        case ColProgram:
            return QString::fromStdString(r.name);
        case ColDevice:
            return QString::fromStdString(r.device);
        case ColSent:
            return QString::number(r.sentKbps / coeff_, 'f', 2) + unit_;
        case ColReceived:
            return QString::number(r.recvKbps / coeff_, 'f', 2) + unit_;
        default:
            return {};
    }
}

QVariant NetUtilTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) {
        return {};
    }
    switch (section) {
        case ColPid:
            return QStringLiteral("PID");
        case ColUser:
            return QStringLiteral("User");
        case ColProgram:
            return QStringLiteral("Program");
        case ColDevice:
            return QStringLiteral("Device");
        case ColSent:
            return QStringLiteral("Sent");
        case ColReceived:
            return QStringLiteral("Received");
        default:
            return {};
    }
}

void NetUtilTableModel::setRows(QVector<NetUtilRow>&& rows, double coeff, const QString& unit) {
    beginResetModel();
    rows_ = std::move(rows);
    coeff_ = coeff > 0.0 ? coeff : 1.0;
    unit_ = unit;
    endResetModel();
}

int NetUtilTableModel::findRowByPid(pid_t pid) const {
    if (pid <= 0) {
        return -1;
    }
    for (int i = 0; i < rows_.size(); ++i) {
        if (rows_.at(i).pid == pid) {
            return i;
        }
    }
    return -1;
}

pid_t NetUtilTableModel::pidAt(int row) const {
    if (row < 0 || row >= rows_.size()) {
        return -1;
    }
    return rows_.at(row).pid;
}

std::pair<int, int> Nethogs::create_self_pipe() {
    int pfd[2];
    if (pipe(pfd) == -1) {
        return std::make_pair(-1, -1);
    }
    if (fcntl(pfd[0], F_SETFL, fcntl(pfd[0], F_GETFL) | O_NONBLOCK) == -1 ||
        fcntl(pfd[1], F_SETFL, fcntl(pfd[1], F_GETFL) | O_NONBLOCK) == -1) {
        ::close(pfd[0]);
        ::close(pfd[1]);
        return std::make_pair(-1, -1);
    }
    return std::make_pair(pfd[0], pfd[1]);
}

bool Nethogs::wait_for_next_trigger() {
    if (pc_loop_use_select && !pc_loop_fd_list.empty()) {
        FD_ZERO(&pc_loop_fd_set);
        int nfds = 0;
        for (int fd : pc_loop_fd_list) {
            if (fd < 0 || fd >= FD_SETSIZE) {
                continue;
            }
            nfds = std::max(nfds, fd + 1);
            FD_SET(fd, &pc_loop_fd_set);
        }
        timeval timeout = {refreshdelay, 0};
        if (select(nfds, &pc_loop_fd_set, nullptr, nullptr, &timeout) != -1) {
            if (self_pipe.first != -1 && self_pipe.first < FD_SETSIZE &&
                FD_ISSET(self_pipe.first, &pc_loop_fd_set)) {
                return false;
            }
        }
    } else {
        usleep(50000);
    }
    return true;
}

void Nethogs::clean_up() {
    for (auto& h : handles) {
        if (h.content != nullptr) {
            if (h.content->pcap_handle != nullptr) {
                pcap_close(h.content->pcap_handle);
                h.content->pcap_handle = nullptr;
            }
            std::free(h.content);
            h.content = nullptr;
        }
    }
    handles.clear();

    if (self_pipe.first != -1) {
        ::close(self_pipe.first);
        self_pipe.first = -1;
    }
    if (self_pipe.second != -1) {
        ::close(self_pipe.second);
        self_pipe.second = -1;
    }
    pc_loop_fd_list.clear();

    if (userdata != nullptr) {
        std::free(userdata);
        userdata = nullptr;
    }

    while (devices != nullptr) {
        device* next = devices->next;
        std::free(const_cast<char*>(devices->name));
        delete devices;
        devices = next;
    }

    procclean();
}

Nethogs::Nethogs() {
    qRegisterMetaType<QVector<NetUtilRow>>("QVector<NetUtilRow>");
    g_nethogs_quit.store(false, std::memory_order_release);

    process_init();
    devices = get_devices(0, nullptr, all);
    if (devices == nullptr) {
        std::cerr << "Nethogs: no eligible network devices found" << std::endl;
        return;
    }

    self_pipe = create_self_pipe();
    if (self_pipe.first == -1 || self_pipe.second == -1) {
        std::cerr << "Nethogs: failed to create self-pipe" << std::endl;
        return;
    }
    pc_loop_fd_list.push_back(self_pipe.first);

    current_dev = devices;
    while (current_dev != nullptr) {
        ++nb_devices;

        if (!getLocal(current_dev->name, tracemode)) {
            ++nb_failed_devices;
            current_dev = current_dev->next;
            continue;
        }

        dp_handle* newhandle =
            dp_open_live(current_dev->name, BUFSIZ, promisc, 100, filter, errbuf);
        if (newhandle != nullptr) {
            dp_addcb(newhandle, dp_packet_ip, process_ip);
            dp_addcb(newhandle, dp_packet_ip6, process_ip6);
            dp_addcb(newhandle, dp_packet_tcp, process_tcp);
            dp_addcb(newhandle, dp_packet_udp, process_udp);
            if (dp_setnonblock(newhandle, 1, errbuf) == -1) {
                std::cerr << "Nethogs: failed to set nonblocking mode on "
                          << current_dev->name << std::endl;
            }
            handles.push_front(handle(newhandle, current_dev->name));

            if (pc_loop_use_select) {
                const int fd = pcap_get_selectable_fd(newhandle->pcap_handle);
                if (fd != -1 && fd < FD_SETSIZE) {
                    pc_loop_fd_list.push_back(fd);
                } else {
                    pc_loop_use_select = false;
                }
            }
        } else {
            ++nb_failed_devices;
        }

        current_dev = current_dev->next;
    }

    if (nb_devices == 0 || nb_devices == nb_failed_devices) {
        std::cerr << "Nethogs: unable to open capture handles (per-process table disabled)"
                  << std::endl;
        clean_up();
        return;
    }

    userdata = static_cast<dpargs*>(std::malloc(sizeof(struct dpargs)));
    initialized_ = true;
}

Nethogs::~Nethogs() {
    stop();
    if (!running_.load(std::memory_order_acquire)) {
        clean_up();
    }
}

void Nethogs::update() {
    refreshconninode();
    refreshcount++;

    if (viewMode == VIEWMODE_KBPS || viewMode == VIEWMODE_MBPS ||
        viewMode == VIEWMODE_GBPS) {
        remove_timed_out_processes();
    }

    QVector<NetUtilRow> rows;
    rows.reserve(processes != nullptr ? processes->size() : 0);

    ProcList* curproc = processes;
    while (curproc != nullptr) {
        Process* proc = curproc->getVal();
        assert(proc != nullptr);

        float value_sent = 0.0f;
        float value_recv = 0.0f;
        proc->getkbps(&value_recv, &value_sent);

        if (proc->pid > 0) {
            NetUtilRow row;
            row.pid = proc->pid;
            row.uid = proc->getUid();
            row.user = resolveUsernameStd(row.uid);
            row.name = proc->name != nullptr ? proc->name : "";
            row.device = proc->devicename != nullptr ? proc->devicename : "";
            row.sentKbps = value_sent;
            row.recvKbps = value_recv;
            rows.push_back(std::move(row));
        }

        curproc = curproc->next;
    }

    std::sort(rows.begin(), rows.end(), [](const NetUtilRow& a, const NetUtilRow& b) {
        if (a.recvKbps != b.recvKbps) {
            return a.recvKbps > b.recvKbps;
        }
        return a.sentKbps > b.sentKbps;
    });

    emit updateNetUtilSignal(std::move(rows));
    if (refreshlimit != 0 && refreshcount >= refreshlimit) {
        quit_cb(0);
    }
}

void Nethogs::process_loop() {
    while (!g_nethogs_quit.load(std::memory_order_acquire)) {
        bool packets_read = false;

        for (auto& current_handle : handles) {
            userdata->device = current_handle.devicename;
            userdata->sa_family = AF_UNSPEC;
            const int retval = dp_dispatch(current_handle.content, -1,
                                           reinterpret_cast<u_char*>(userdata),
                                           sizeof(struct dpargs));
            if (retval > 0) {
                packets_read = true;
            }
        }

        const time_t now = ::time(nullptr);
        if (last_refresh_time + refreshdelay <= now) {
            last_refresh_time = now;
            update();
            ++refresh_count;
            if (garbage_collection_period > 0 &&
                refresh_count % garbage_collection_period == 0) {
                garbage_collect_processes();
            }
        }

        if (!packets_read) {
            if (!wait_for_next_trigger()) {
                break;
            }
        }
    }
    clean_up();
    running_.store(false, std::memory_order_release);
}

void Nethogs::start() {
    if (!initialized_ || running_.load(std::memory_order_acquire)) {
        return;
    }
    g_nethogs_quit.store(false, std::memory_order_release);
    running_.store(true, std::memory_order_release);
    netProcess = std::thread(&Nethogs::process_loop, this);
}

void Nethogs::stop() {
    g_nethogs_quit.store(true, std::memory_order_release);
    if (self_pipe.second != -1) {
        const ssize_t ignored = write(self_pipe.second, "x", 1);
        (void)ignored;
    }
    if (netProcess.joinable()) {
        netProcess.join();
    }
}

void MainWindow::initNetUtil() {
    netUtilModel = new NetUtilTableModel(this);
    netUtilProxy = new QSortFilterProxyModel(this);
    netUtilProxy->setSourceModel(netUtilModel);
    netUtilProxy->setSortRole(NetUtilTableModel::SortRole);

    ui->netTabel->setModel(netUtilProxy);
    ui->netTabel->setSortingEnabled(true);
    ui->netTabel->sortByColumn(NetUtilTableModel::ColReceived, Qt::DescendingOrder);
    ui->netTabel->setEditTriggers(QAbstractItemView::NoEditTriggers);
    ui->netTabel->setSelectionBehavior(QAbstractItemView::SelectRows);
    ui->netTabel->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->netTabel->setAlternatingRowColors(true);
    ui->netTabel->verticalHeader()->setVisible(false);
    ui->netTabel->verticalHeader()->setDefaultSectionSize(24);
    ui->netTabel->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    ui->netTabel->horizontalHeader()->setSectionResizeMode(NetUtilTableModel::ColProgram,
                                                           QHeaderView::Stretch);
    ui->netTabel->setColumnWidth(NetUtilTableModel::ColPid, 64);
    ui->netTabel->setColumnWidth(NetUtilTableModel::ColUser, 82);
    ui->netTabel->setColumnWidth(NetUtilTableModel::ColDevice, 76);
    ui->netTabel->setColumnWidth(NetUtilTableModel::ColSent, 88);
    ui->netTabel->setColumnWidth(NetUtilTableModel::ColReceived, 88);

    ui->netSummaryLabel->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    ui->netSummaryLabel->setText(QStringLiteral("Sent: 0.00 KB/s  ·  Received: 0.00 KB/s  ·  Processes: 0"));
}

void MainWindow::updateNetUtil(QVector<NetUtilRow> rows) {
    pid_t prevPid = -1;
    if (ui->netTabel->currentIndex().isValid()) {
        const QModelIndex srcIdx = netUtilProxy->mapToSource(ui->netTabel->currentIndex());
        prevPid = netUtilModel->pidAt(srcIdx.row());
    }

    double totalSent = 0.0;
    double totalRecv = 0.0;
    for (const auto& row : rows) {
        totalSent += row.sentKbps;
        totalRecv += row.recvKbps;
    }

    const double peak = std::max(totalSent, totalRecv);
    double coeff = 1.0;
    if (peak > 2.0 * 1024.0 * 1024.0) {
        unit = QStringLiteral(" GB/s");
        coeff = 1024.0 * 1024.0;
    } else if (peak > 2048.0) {
        unit = QStringLiteral(" MB/s");
        coeff = 1024.0;
    } else {
        unit = QStringLiteral(" KB/s");
        coeff = 1.0;
    }

    const int count = rows.size();
    netUtilModel->setRows(std::move(rows), coeff, unit);

    if (prevPid > 0) {
        const int srcRow = netUtilModel->findRowByPid(prevPid);
        if (srcRow >= 0) {
            const QModelIndex proxyIdx = netUtilProxy->mapFromSource(netUtilModel->index(srcRow, 0));
            if (proxyIdx.isValid()) {
                ui->netTabel->selectionModel()->setCurrentIndex(
                    proxyIdx,
                    QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
            }
        }
    }

    ui->netSummaryLabel->setText(
        QString("Sent: %1%2  ·  Received: %3%2  ·  Processes: %4")
            .arg(totalSent / coeff, 0, 'f', 2)
            .arg(unit)
            .arg(totalRecv / coeff, 0, 'f', 2)
            .arg(count));
}
