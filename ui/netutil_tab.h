#ifndef DITA_NETUTIL_TAB_H
#define DITA_NETUTIL_TAB_H

#include <QAbstractTableModel>
#include <QObject>
#include <QSortFilterProxyModel>
#include <QVector>
#include <atomic>
#include <set>
#include <string>
#include <sys/types.h>
#include <thread>
#include <utility>
#include <vector>

#include "core/nethogs/src/decpcap.h"
#include "core/nethogs/src/devices.h"
#include "core/nethogs/src/process.h"

struct NetUtilRow {
    pid_t pid = 0;
    uid_t uid = 0;
    std::string user;
    std::string name;
    std::string device;
    double sentKbps = 0.0;
    double recvKbps = 0.0;
};

Q_DECLARE_METATYPE(QVector<NetUtilRow>)

class NetUtilTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column {
        ColPid = 0,
        ColUser,
        ColProgram,
        ColDevice,
        ColSent,
        ColReceived,
        ColCount
    };

    static constexpr int SortRole = Qt::UserRole;

    explicit NetUtilTableModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    int columnCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    void setRows(QVector<NetUtilRow>&& rows, double coeff, const QString& unit);
    int findRowByPid(pid_t pid) const;
    pid_t pidAt(int row) const;

private:
    QVector<NetUtilRow> rows_;
    double coeff_ = 1.0;
    QString unit_ = QStringLiteral(" KB/s");
};

extern std::set<pid_t> pidsToWatch;
extern ProcList* processes;

class Nethogs : public QObject {
    Q_OBJECT
signals:
    void updateNetUtilSignal(QVector<NetUtilRow> rows);

private:
    time_t last_refresh_time = 0;
    fd_set pc_loop_fd_set{};
    std::vector<int> pc_loop_fd_list;
    bool pc_loop_use_select = true;
    std::thread netProcess;
    int promisc = 0;
    bool all = true;
    char* filter = nullptr;
    int garbage_collection_period = 50;
    char errbuf[PCAP_ERRBUF_SIZE]{};
    device* devices = nullptr;
    int nb_devices = 0;
    int nb_failed_devices = 0;

    device* current_dev = nullptr;
    struct dpargs* userdata = nullptr;
    int refresh_count = 0;
    bool initialized_ = false;
    std::atomic<bool> running_{false};

    static std::pair<int, int> create_self_pipe();
    bool wait_for_next_trigger();
    void clean_up();
    void update();
    void process_loop();

public:
    Nethogs();
    ~Nethogs() override;

    bool isAvailable() const { return initialized_; }
    void start();
    void stop();
};

#endif // DITA_NETUTIL_TAB_H
