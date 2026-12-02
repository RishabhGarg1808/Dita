#ifndef DITA_MAINWINDOW_H
#define DITA_MAINWINDOW_H

#include <QColor>
#include <QHash>
#include <QListWidgetItem>
#include <QSortFilterProxyModel>
#include <QTimer>
#include <QVector>
#include <QWidget>
#include <memory>

#include "DevHandler.h"
#include "core/metrics/Capabilities.h"
#include "core/metrics/ProcessMetrics.h"
#include "ui/Theme.h"
#include "ui/flow_table_model.h"
#include "ui/netutil_tab.h"

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

struct DitaLaunchOptions {
    QString interfaceName;
    QString bpfFilter;
    bool promiscuous = true;
    ThemeMode themeMode = ThemeMode::Dark;
    bool hasThemeOverride = false;
    CapabilityStatus capStatus{};
};

class MainWindow : public QWidget {
    Q_OBJECT
public:
    explicit MainWindow(const DitaLaunchOptions& opts = DitaLaunchOptions{},
                        QWidget* parent = nullptr);
    ~MainWindow() override;

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void onTick();
    void reinit();
    void applyBpfFilter();
    void clearBpfFilter();
    void togglePause(bool paused);
    void resetStats();
    void toggleTheme();
    void setViewMode(int mode);
    void updateNetUtil(QVector<NetUtilRow> rows);
    void updateAlertsTabPing(const QString& source, const QString& detail);
    void updateAlertsTabSSH(const QString& source, const QString& status);
    void updateAlertsTabArp(const QString& ip, const QString& detail);
    void clearAlerts();
    void updateSelectedFlowDetail();
    void showFlowContextMenu(const QPoint& pos);

private:
    enum ViewMode {
        ViewSplit = 0,
        ViewFlows = 1,
        ViewProcs = 2
    };

    void updateServiceStats();
    void updateTelemetryBar(const Graph::ServiceRates& rates);
    void initDevList();
    void getselectedDev();
    void initService();
    void initNetUtil();
    void initStats();
    void setupShortcuts();
    void setupProtoChips();
    void loadUiState();
    void saveUiState() const;
    void setBpfVisualState(const QString& state);
    void refreshAlertColors();
    void addOrUpdateAlert(const QString& key,
                          const QString& kind,
                          const QString& sourceIp,
                          const QString& text);

    static constexpr int kMaxAlertEntries = 500;

    Ui::MainWindow* ui = nullptr;
    std::unique_ptr<Analyzer> analyzer;
    std::unique_ptr<Graph> graph;
    std::unique_ptr<DevHandler> DevHandle;
    std::unique_ptr<Nethogs> nethogs;
    ProcessMetrics processMetrics_;

    QString unit = QStringLiteral(" KB/s");
    bool paused_ = false;
    ThemeMode themeMode_ = ThemeMode::Dark;
    CapabilityStatus capStatus_{};
    QTimer* timer = nullptr;

    FlowTableModel* flowModel = nullptr;
    FlowFilterProxyModel* flowProxy = nullptr;
    NetUtilTableModel* netUtilModel = nullptr;
    QSortFilterProxyModel* netUtilProxy = nullptr;
    QString selectedFlowIdentity_;
    QHash<QString, QListWidgetItem*> alertItems_;
};

#endif // DITA_MAINWINDOW_H
