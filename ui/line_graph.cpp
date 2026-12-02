#include "ui/TrafficChartWidget.h"

#include <QButtonGroup>
#include <QDateTime>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QMargins>
#include <QMouseEvent>
#include <QPainter>
#include <QPen>
#include <QToolTip>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>

namespace {

constexpr std::array<const char*, 7> kProtoNames = {
    "TCP", "UDP", "TLS", "HTTP", "DNS", "ICMP", "SSH"
};

QString formatRateShort(double val, TrafficChartWidget::Metric metric) {
    if (metric == TrafficChartWidget::Metric::PacketsPerSec) {
        if (val >= 1000.0) {
            return QString("%1k/s").arg(val / 1000.0, 0, 'f', 1);
        }
        return QString("%1/s").arg(val, 0, 'f', val >= 10.0 ? 0 : 1);
    }
    if (val >= 1024.0 * 1024.0) {
        return QString("%1M").arg(val / (1024.0 * 1024.0), 0, 'f', 1);
    }
    if (val >= 1024.0) {
        return QString("%1K").arg(val / 1024.0, 0, 'f', 1);
    }
    return QString("%1B").arg(val, 0, 'f', 0);
}

} // namespace

TrafficChartWidget::TrafficChartWidget(QWidget* parent) : QFrame(parent) {
    setObjectName(QStringLiteral("chartCard"));

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(10, 8, 10, 8);
    root->setSpacing(6);

    // Header row: title, metric switch, time window, peak readout
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(6);

    auto* title = new QLabel(QStringLiteral("TRAFFIC RATE"), this);
    title->setProperty("role", QStringLiteral("sectionTitle"));
    headerRow->addWidget(title);
    headerRow->addSpacing(6);

    ppsBtn_ = new QPushButton(QStringLiteral("Packets/s"), this);
    bwBtn_ = new QPushButton(QStringLiteral("Bandwidth"), this);
    for (QPushButton* b : {ppsBtn_, bwBtn_}) {
        b->setCheckable(true);
        b->setProperty("chip", true);
    }
    ppsBtn_->setChecked(true);

    auto* metricGroup = new QButtonGroup(this);
    metricGroup->setExclusive(true);
    metricGroup->addButton(ppsBtn_);
    metricGroup->addButton(bwBtn_);
    headerRow->addWidget(ppsBtn_);
    headerRow->addWidget(bwBtn_);
    headerRow->addSpacing(8);

    win1mBtn_ = new QPushButton(QStringLiteral("1m"), this);
    win5mBtn_ = new QPushButton(QStringLiteral("5m"), this);
    win10mBtn_ = new QPushButton(QStringLiteral("10m"), this);
    for (QPushButton* b : {win1mBtn_, win5mBtn_, win10mBtn_}) {
        b->setCheckable(true);
        b->setProperty("chip", true);
    }
    win1mBtn_->setChecked(true);

    auto* winGroup = new QButtonGroup(this);
    winGroup->setExclusive(true);
    winGroup->addButton(win1mBtn_);
    winGroup->addButton(win5mBtn_);
    winGroup->addButton(win10mBtn_);
    headerRow->addWidget(win1mBtn_);
    headerRow->addWidget(win5mBtn_);
    headerRow->addWidget(win10mBtn_);

    headerRow->addStretch(1);

    peakLabel_ = new QLabel(QStringLiteral("Peak: 0.0 /s"), this);
    peakLabel_->setProperty("role", QStringLiteral("muted"));
    peakLabel_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    headerRow->addWidget(peakLabel_);
    root->addLayout(headerRow);

    // Interactive protocol legend/toggle chips
    auto* protoRow = new QHBoxLayout();
    protoRow->setSpacing(4);
    const auto& colors = DitaTheme::protocolColors();
    for (int i = 0; i < kProtoCount; ++i) {
        auto* btn = new QPushButton(QString::fromLatin1(kProtoNames[i]), this);
        btn->setCheckable(true);
        btn->setChecked(true);
        btn->setProperty("chip", true);
        btn->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        btn->setIconSize(QSize(10, 10));
        btn->setToolTip(QString("Toggle %1 series").arg(kProtoNames[i]));
        protoButtons_[static_cast<size_t>(i)] = btn;
        protoRow->addWidget(btn);

        connect(btn, &QPushButton::toggled, this, [this, i, btn](bool checked) {
            protoVisible_[static_cast<size_t>(i)] = checked;
            const auto& curColors = DitaTheme::protocolColors(theme_);
            const QColor c = curColors[static_cast<size_t>(i)];
            const QColor muted = (theme_ == ThemeMode::Dark) ? QColor("#677084") : QColor("#8f98ab");
            btn->setIcon(DitaTheme::makeColorDotIcon(checked ? c : muted, checked, 10));
            if (areaSeries_[static_cast<size_t>(i)] != nullptr) {
                areaSeries_[static_cast<size_t>(i)]->setVisible(checked);
            }
            const qint64 nowMs = history_.empty()
                                     ? QDateTime::currentMSecsSinceEpoch()
                                     : history_.back().timestampMs;
            updateAxisRanges(nowMs);
        });
    }
    protoRow->addStretch(1);
    root->addLayout(protoRow);

    // Chart setup
    chart_ = new QChart();
    chart_->legend()->hide();
    chart_->setMargins(QMargins(2, 4, 8, 2));
    chart_->setAnimationOptions(QChart::NoAnimation);

    xAxis_ = new QDateTimeAxis(chart_);
    xAxis_->setFormat(QStringLiteral("hh:mm:ss"));
    xAxis_->setTickCount(5);
    const QDateTime now = QDateTime::currentDateTime();
    xAxis_->setRange(now.addSecs(-windowSeconds_), now);
    chart_->addAxis(xAxis_, Qt::AlignBottom);

    yAxis_ = new QValueAxis(chart_);
    yAxis_->setTitleText(QStringLiteral("Packets / s"));
    yAxis_->setRange(0.0, 10.0);
    yAxis_->setLabelFormat(QStringLiteral("%.0f"));
    chart_->addAxis(yAxis_, Qt::AlignLeft);

    for (int i = 0; i < kProtoCount; ++i) {
        auto* upper = new QLineSeries(chart_);
        upper->setName(QString::fromLatin1(kProtoNames[i]));

        auto* area = new QAreaSeries(upper, nullptr);
        area->setName(QString::fromLatin1(kProtoNames[i]));

        const QColor c = colors[static_cast<size_t>(i)];
        QPen linePen(c);
        linePen.setWidthF(1.8);
        area->setPen(linePen);

        QColor fillColor = c;
        fillColor.setAlpha(28);
        area->setBrush(fillColor);

        chart_->addSeries(area);
        area->attachAxis(xAxis_);
        area->attachAxis(yAxis_);

        lineSeries_[static_cast<size_t>(i)] = upper;
        areaSeries_[static_cast<size_t>(i)] = area;
    }

    chartView_ = new QChartView(chart_, this);
    chartView_->setRenderHint(QPainter::Antialiasing);
    chartView_->setMouseTracking(true);
    chartView_->viewport()->setMouseTracking(true);
    chartView_->viewport()->installEventFilter(this);
    root->addWidget(chartView_, 1);

    connect(ppsBtn_, &QPushButton::clicked, this, [this]() {
        setMetric(Metric::PacketsPerSec);
    });
    connect(bwBtn_, &QPushButton::clicked, this, [this]() {
        setMetric(Metric::BytesPerSec);
    });
    connect(win1mBtn_, &QPushButton::clicked, this, [this]() { setWindowSeconds(60); });
    connect(win5mBtn_, &QPushButton::clicked, this, [this]() { setWindowSeconds(300); });
    connect(win10mBtn_, &QPushButton::clicked, this, [this]() { setWindowSeconds(600); });

    applyTheme(ThemeMode::Dark);
}

void TrafficChartWidget::applyTheme(ThemeMode mode) {
    theme_ = mode;
    DitaTheme::applyChartTheme(chart_, mode);
    const auto& colors = DitaTheme::protocolColors(mode);
    const QString activeText = (mode == ThemeMode::Dark) ? QStringLiteral("#e3e7f0")
                                                         : QStringLiteral("#181d27");
    const QString inactiveHex = (mode == ThemeMode::Dark) ? QStringLiteral("#677084")
                                                          : QStringLiteral("#7a8294");
    const QString inactiveBorder = (mode == ThemeMode::Dark) ? QStringLiteral("#353c4d")
                                                             : QStringLiteral("#c2c8d4");
    const QColor mutedDot = (mode == ThemeMode::Dark) ? QColor("#677084")
                                                      : QColor("#8f98ab");
    for (int i = 0; i < kProtoCount; ++i) {
        const QColor c = colors[static_cast<size_t>(i)];
        if (areaSeries_[static_cast<size_t>(i)] != nullptr) {
            QPen pen(c);
            pen.setWidthF(1.8);
            areaSeries_[static_cast<size_t>(i)]->setPen(pen);
            QColor fill = c;
            fill.setAlpha(mode == ThemeMode::Light ? 36 : 28);
            areaSeries_[static_cast<size_t>(i)]->setBrush(fill);
        }
        if (QPushButton* btn = protoButtons_[static_cast<size_t>(i)]; btn != nullptr) {
            const bool checked = btn->isChecked();
            btn->setIcon(DitaTheme::makeColorDotIcon(checked ? c : mutedDot, checked, 10));
            const QString tint = QString("rgba(%1, %2, %3, %4)")
                                     .arg(c.red())
                                     .arg(c.green())
                                     .arg(c.blue())
                                     .arg(mode == ThemeMode::Light ? 26 : 34);
            btn->setStyleSheet(
                QString("QPushButton, QPushButton:checked {"
                        "  border-color: %1;"
                        "  border-left: 3px solid %1;"
                        "  background-color: %2;"
                        "  color: %3;"
                        "}"
                        "QPushButton:!checked {"
                        "  color: %4;"
                        "  border-color: %5;"
                        "  border-left: 3px solid %5;"
                        "  background-color: transparent;"
                        "}")
                    .arg(c.name(), tint, activeText, inactiveHex, inactiveBorder));
        }
    }
}

void TrafficChartWidget::setMetric(Metric metric) {
    if (metric_ == metric) {
        return;
    }
    metric_ = metric;
    rebuildSeriesFromHistory();
}

void TrafficChartWidget::setWindowSeconds(int seconds) {
    if (windowSeconds_ == seconds) {
        return;
    }
    windowSeconds_ = seconds;
    xAxis_->setFormat(seconds >= 300 ? QStringLiteral("hh:mm") : QStringLiteral("hh:mm:ss"));
    const qint64 nowMs = history_.empty()
                             ? QDateTime::currentMSecsSinceEpoch()
                             : history_.back().timestampMs;
    updateAxisRanges(nowMs);
}

void TrafficChartWidget::appendSample(const Graph::ServiceRates& rates) {
    HistorySample s;
    s.timestampMs = QDateTime::currentMSecsSinceEpoch();
    s.pps = {rates.tcp, rates.udp, rates.ssl, rates.http, rates.dns, rates.icmp, rates.ssh};
    s.bps = {rates.tcpBps, rates.udpBps, rates.sslBps, rates.httpBps,
             rates.dnsBps, rates.icmpBps, rates.sshBps};

    history_.push_back(s);
    while (static_cast<int>(history_.size()) > kMaxSamples) {
        history_.pop_front();
    }

    if (metric_ == Metric::BytesPerSec) {
        // Recompute divisor cleanly when unit scale crosses KB/MB threshold.
        const double prevDiv = bwDivisor_;
        double peakBps = 0.0;
        const qint64 cutoffMs = s.timestampMs - static_cast<qint64>(windowSeconds_) * 1000;
        for (const auto& item : history_) {
            if (item.timestampMs < cutoffMs) {
                continue;
            }
            for (int i = 0; i < kProtoCount; ++i) {
                if (protoVisible_[static_cast<size_t>(i)]) {
                    peakBps = std::max(peakBps, item.bps[static_cast<size_t>(i)]);
                }
            }
        }
        double newDiv = 1024.0;
        QString newUnit = QStringLiteral("KB/s");
        if (peakBps >= 2.0 * 1024.0 * 1024.0) {
            newDiv = 1024.0 * 1024.0;
            newUnit = QStringLiteral("MB/s");
        } else if (peakBps < 2048.0) {
            newDiv = 1.0;
            newUnit = QStringLiteral("B/s");
        }
        if (std::abs(newDiv - prevDiv) > 0.5) {
            bwDivisor_ = newDiv;
            bwUnit_ = newUnit;
            rebuildSeriesFromHistory();
            updateProtoLabels(&history_.back());
            return;
        }
    }

    for (int i = 0; i < kProtoCount; ++i) {
        QLineSeries* series = lineSeries_[static_cast<size_t>(i)];
        if (series == nullptr) {
            continue;
        }
        const double y = (metric_ == Metric::PacketsPerSec)
                             ? s.pps[static_cast<size_t>(i)]
                             : (s.bps[static_cast<size_t>(i)] / bwDivisor_);
        series->append(s.timestampMs, y);
        while (series->count() > kMaxSamples) {
            series->remove(0);
        }
    }

    updateAxisRanges(s.timestampMs);
    updateProtoLabels(&history_.back());
}

void TrafficChartWidget::rebuildSeriesFromHistory() {
    if (metric_ == Metric::BytesPerSec) {
        double peakBps = 0.0;
        const qint64 cutoffMs = history_.empty()
                                    ? 0
                                    : (history_.back().timestampMs -
                                       static_cast<qint64>(windowSeconds_) * 1000);
        for (const auto& item : history_) {
            if (item.timestampMs < cutoffMs) {
                continue;
            }
            for (int i = 0; i < kProtoCount; ++i) {
                if (protoVisible_[static_cast<size_t>(i)]) {
                    peakBps = std::max(peakBps, item.bps[static_cast<size_t>(i)]);
                }
            }
        }
        if (peakBps >= 2.0 * 1024.0 * 1024.0) {
            bwDivisor_ = 1024.0 * 1024.0;
            bwUnit_ = QStringLiteral("MB/s");
        } else if (peakBps >= 2048.0) {
            bwDivisor_ = 1024.0;
            bwUnit_ = QStringLiteral("KB/s");
        } else {
            bwDivisor_ = 1.0;
            bwUnit_ = QStringLiteral("B/s");
        }
    }

    for (int i = 0; i < kProtoCount; ++i) {
        QLineSeries* series = lineSeries_[static_cast<size_t>(i)];
        if (series == nullptr) {
            continue;
        }
        QList<QPointF> pts;
        pts.reserve(static_cast<qsizetype>(history_.size()));
        for (const auto& item : history_) {
            const double y = (metric_ == Metric::PacketsPerSec)
                                 ? item.pps[static_cast<size_t>(i)]
                                 : (item.bps[static_cast<size_t>(i)] / bwDivisor_);
            pts.append(QPointF(static_cast<double>(item.timestampMs), y));
        }
        series->replace(pts);
    }

    const qint64 nowMs = history_.empty()
                             ? QDateTime::currentMSecsSinceEpoch()
                             : history_.back().timestampMs;
    updateAxisRanges(nowMs);
    updateProtoLabels(history_.empty() ? nullptr : &history_.back());
}

void TrafficChartWidget::updateAxisRanges(qint64 nowMs) {
    const QDateTime endDt = QDateTime::fromMSecsSinceEpoch(nowMs);
    const QDateTime startDt = endDt.addSecs(-windowSeconds_);
    xAxis_->setRange(startDt, endDt);

    const qint64 cutoffMs = nowMs - static_cast<qint64>(windowSeconds_) * 1000;
    double visiblePeak = 0.0;
    for (const auto& item : history_) {
        if (item.timestampMs < cutoffMs) {
            continue;
        }
        for (int i = 0; i < kProtoCount; ++i) {
            if (!protoVisible_[static_cast<size_t>(i)]) {
                continue;
            }
            const double y = (metric_ == Metric::PacketsPerSec)
                                 ? item.pps[static_cast<size_t>(i)]
                                 : (item.bps[static_cast<size_t>(i)] / bwDivisor_);
            visiblePeak = std::max(visiblePeak, y);
        }
    }

    const double minScale = (metric_ == Metric::PacketsPerSec)
                                ? 10.0
                                : (bwDivisor_ == 1.0 ? 512.0 : 4.0);
    const double yMax = std::max(minScale, visiblePeak * 1.25);

    if (metric_ == Metric::PacketsPerSec) {
        yAxis_->setTitleText(QStringLiteral("Packets / s"));
        yAxis_->setLabelFormat(QStringLiteral("%.0f"));
        peakLabel_->setText(QString("Peak: %1 /s").arg(visiblePeak, 0, 'f', visiblePeak >= 10.0 ? 0 : 1));
    } else {
        yAxis_->setTitleText(bwUnit_);
        yAxis_->setLabelFormat(bwDivisor_ >= 1024.0 * 1024.0 ? QStringLiteral("%.1f")
                                                             : QStringLiteral("%.0f"));
        peakLabel_->setText(QString("Peak: %1 %2")
                                .arg(visiblePeak, 0, 'f', visiblePeak >= 10.0 ? 1 : 2)
                                .arg(bwUnit_));
    }
    yAxis_->setRange(0.0, yMax);
}

void TrafficChartWidget::updateProtoLabels(const HistorySample* latest) {
    for (int i = 0; i < kProtoCount; ++i) {
        QPushButton* btn = protoButtons_[static_cast<size_t>(i)];
        if (btn == nullptr) {
            continue;
        }
        if (latest == nullptr) {
            btn->setText(QString::fromLatin1(kProtoNames[i]));
        } else {
            const double rawVal = (metric_ == Metric::PacketsPerSec)
                                      ? latest->pps[static_cast<size_t>(i)]
                                      : latest->bps[static_cast<size_t>(i)];
            btn->setText(QString("%1 %2")
                             .arg(kProtoNames[i], formatRateShort(rawVal, metric_)));
        }
    }
}

void TrafficChartWidget::clear() {
    history_.clear();
    for (QLineSeries* s : lineSeries_) {
        if (s != nullptr) {
            s->clear();
        }
    }
    updateAxisRanges(QDateTime::currentMSecsSinceEpoch());
    updateProtoLabels(nullptr);
}

bool TrafficChartWidget::eventFilter(QObject* watched, QEvent* event) {
    if (watched == chartView_->viewport()) {
        if (event->type() == QEvent::MouseMove) {
            auto* me = static_cast<QMouseEvent*>(event);
            showTooltipAtChartPos(me->position());
        } else if (event->type() == QEvent::Leave) {
            QToolTip::hideText();
        }
    }
    return QFrame::eventFilter(watched, event);
}

void TrafficChartWidget::showTooltipAtChartPos(const QPointF& widgetPos) {
    if (history_.empty() || !chart_->plotArea().contains(widgetPos)) {
        QToolTip::hideText();
        return;
    }

    const QPointF chartVal = chart_->mapToValue(widgetPos, areaSeries_[0]);
    const qint64 targetMs = static_cast<qint64>(chartVal.x());

    const HistorySample* closest = nullptr;
    qint64 bestDist = std::numeric_limits<qint64>::max();
    for (const auto& item : history_) {
        const qint64 d = std::abs(item.timestampMs - targetMs);
        if (d < bestDist) {
            bestDist = d;
            closest = &item;
        }
    }

    if (closest == nullptr || bestDist > 5000) {
        QToolTip::hideText();
        return;
    }

    const auto& colors = DitaTheme::protocolColors(theme_);
    QStringList lines;
    lines << QString("<b>%1</b>")
                 .arg(QDateTime::fromMSecsSinceEpoch(closest->timestampMs)
                          .toString(QStringLiteral("HH:mm:ss")));
    for (int i = 0; i < kProtoCount; ++i) {
        if (!protoVisible_[static_cast<size_t>(i)]) {
            continue;
        }
        const double raw = (metric_ == Metric::PacketsPerSec)
                               ? closest->pps[static_cast<size_t>(i)]
                               : closest->bps[static_cast<size_t>(i)];
        const QString valStr = (metric_ == Metric::PacketsPerSec)
                                   ? QString("%1 pps").arg(raw, 0, 'f', 1)
                                   : QString("%1 %2").arg(raw / bwDivisor_, 0, 'f', 1).arg(bwUnit_);
        lines << QString("<span style='color:%1;'>&#9679;</span> <b>%2</b>: %3")
                     .arg(colors[static_cast<size_t>(i)].name(), kProtoNames[i], valStr);
    }

    const QPoint globalPos = chartView_->viewport()->mapToGlobal(widgetPos.toPoint());
    QToolTip::showText(globalPos, lines.join(QStringLiteral("<br/>")), chartView_);
}
