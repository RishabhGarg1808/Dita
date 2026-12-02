#ifndef DITA_TRAFFIC_CHART_WIDGET_H
#define DITA_TRAFFIC_CHART_WIDGET_H

#include <QAreaSeries>
#include <QChart>
#include <QChartView>
#include <QDateTimeAxis>
#include <QFrame>
#include <QLabel>
#include <QLineSeries>
#include <QPushButton>
#include <QValueAxis>
#include <array>
#include <deque>

#include "Graph/Graph.h"
#include "ui/Theme.h"

class TrafficChartWidget : public QFrame {
    Q_OBJECT
public:
    enum class Metric {
        PacketsPerSec = 0,
        BytesPerSec = 1
    };

    explicit TrafficChartWidget(QWidget* parent = nullptr);

    void appendSample(const Graph::ServiceRates& rates);
    void clear();
    void applyTheme(ThemeMode mode);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    struct HistorySample {
        qint64 timestampMs = 0;
        std::array<double, 7> pps{};
        std::array<double, 7> bps{};
    };

    static constexpr int kProtoCount = 7;
    static constexpr int kMaxSamples = 650;

    void setMetric(Metric metric);
    void setWindowSeconds(int seconds);
    void rebuildSeriesFromHistory();
    void updateAxisRanges(qint64 nowMs);
    void updateProtoLabels(const HistorySample* latest);
    void showTooltipAtChartPos(const QPointF& widgetPos);

    QChart* chart_ = nullptr;
    QChartView* chartView_ = nullptr;
    QDateTimeAxis* xAxis_ = nullptr;
    QValueAxis* yAxis_ = nullptr;

    std::array<QLineSeries*, kProtoCount> lineSeries_{};
    std::array<QAreaSeries*, kProtoCount> areaSeries_{};
    std::array<QPushButton*, kProtoCount> protoButtons_{};
    std::array<bool, kProtoCount> protoVisible_{true, true, true, true, true, true, true};

    QPushButton* ppsBtn_ = nullptr;
    QPushButton* bwBtn_ = nullptr;
    QPushButton* win1mBtn_ = nullptr;
    QPushButton* win5mBtn_ = nullptr;
    QPushButton* win10mBtn_ = nullptr;
    QLabel* peakLabel_ = nullptr;

    Metric metric_ = Metric::PacketsPerSec;
    int windowSeconds_ = 60;
    double bwDivisor_ = 1024.0;
    QString bwUnit_ = QStringLiteral("KB/s");
    ThemeMode theme_ = ThemeMode::Dark;
    std::deque<HistorySample> history_;
};

#endif // DITA_TRAFFIC_CHART_WIDGET_H
