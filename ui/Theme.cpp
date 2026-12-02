#include "ui/Theme.h"

#include <QAbstractAxis>
#include <QApplication>
#include <QBrush>
#include <QFont>
#include <QPainter>
#include <QPalette>
#include <QPen>
#include <QPixmap>
#include <QStyle>
#include <QStyleFactory>

namespace DitaTheme {

const PaletteTokens& tokensFor(ThemeMode mode) {
    static const PaletteTokens kDark{
        QColor("#111318"), // canvas
        QColor("#171a21"), // surface
        QColor("#1c2029"), // surfaceAlt
        QColor("#212633"), // elevated
        QColor("#262c3a"), // border
        QColor("#e3e7f0"), // text
        QColor("#8a93a6"), // textMuted
        QColor("#5c9ce6"), // accent
        QColor("#4db886"), // ok
        QColor("#d9a441"), // warn
        QColor("#d96464")  // danger
    };
    static const PaletteTokens kLight{
        QColor("#f3f5f8"), // canvas
        QColor("#ffffff"), // surface
        QColor("#eef2f7"), // surfaceAlt
        QColor("#e6ebf2"), // elevated
        QColor("#d2d9e4"), // border
        QColor("#181d27"), // text
        QColor("#596375"), // textMuted
        QColor("#2563a8"), // accent
        QColor("#1f7a4d"), // ok
        QColor("#9c6d12"), // warn
        QColor("#b53737")  // danger
    };
    return (mode == ThemeMode::Light) ? kLight : kDark;
}

const std::array<QColor, 7>& protocolColors(ThemeMode mode) {
    static const std::array<QColor, 7> kDarkColors = {
        QColor("#5c9ce6"), // TCP
        QColor("#4db886"), // UDP
        QColor("#9b84e8"), // TLS
        QColor("#d9a441"), // HTTP
        QColor("#3fb6b6"), // DNS
        QColor("#d96464"), // ICMP
        QColor("#c97cb8")  // SSH
    };
    static const std::array<QColor, 7> kLightColors = {
        QColor("#2563a8"), // TCP
        QColor("#1f7a4d"), // UDP
        QColor("#6a4cc2"), // TLS
        QColor("#b57308"), // HTTP
        QColor("#148080"), // DNS
        QColor("#b83535"), // ICMP
        QColor("#984083")  // SSH
    };
    return (mode == ThemeMode::Light) ? kLightColors : kDarkColors;
}

namespace {

QString buildStylesheet(ThemeMode mode) {
    const bool isLight = (mode == ThemeMode::Light);
    const QString canvas = isLight ? "#f3f5f8" : "#111318";
    const QString card = isLight ? "#ffffff" : "#171a21";
    const QString tableBg = isLight ? "#ffffff" : "#14171d";
    const QString tableAlt = isLight ? "#f7f9fc" : "#181c24";
    const QString headerBg = isLight ? "#eef2f7" : "#1b1f29";
    const QString headerHover = isLight ? "#e4e9f2" : "#212633";
    const QString inputBg = isLight ? "#ffffff" : "#111318";
    const QString border = isLight ? "#d2d9e4" : "#262c3a";
    const QString borderStrong = isLight ? "#b7c1d1" : "#3a4358";
    const QString btnBg = isLight ? "#eef2f7" : "#1e232e";
    const QString btnHover = isLight ? "#e3e9f2" : "#252b38";
    const QString btnPressed = isLight ? "#d7dfec" : "#191d26";
    const QString btnCheckedBg = isLight ? "#dce9f8" : "#22344d";
    const QString btnCheckedText = isLight ? "#102a4c" : "#eef3fc";
    const QString text = isLight ? "#181d27" : "#e3e7f0";
    const QString textMuted = isLight ? "#596375" : "#8a93a6";
    const QString accent = isLight ? "#2563a8" : "#5c9ce6";
    const QString selBg = isLight ? "#dbeafe" : "#24354d";
    const QString selText = isLight ? "#0f172a" : "#f0f4fc";
    const QString valid = isLight ? "#1f7a4d" : "#4db886";
    const QString invalid = isLight ? "#b53737" : "#d96464";
    const QString grid = isLight ? "#e8edf5" : "#1f2430";
    const QString tabIdle = isLight ? "#eef2f7" : "#14171d";
    const QString tabSel = isLight ? "#ffffff" : "#1e2430";
    const QString scrollHandle = isLight ? "#c2cbd9" : "#2c3344";
    const QString scrollHover = isLight ? "#9aa7bc" : "#3e4860";

    return QString(R"(
        QWidget {
            background-color: %1;
            color: %2;
            font-size: 12px;
        }
        QFrame#toolbarFrame, QFrame#chartCard, QFrame#flowsCard,
        QFrame#procsCard, QFrame#railCard {
            background-color: %3;
            border: 1px solid %4;
            border-radius: 6px;
        }
        QFrame#statusFrame {
            background-color: %3;
            border: 1px solid %4;
            border-radius: 4px;
        }
        QLabel {
            background-color: transparent;
            border: none;
        }
        QLabel[role="sectionTitle"] {
            color: %5;
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.6px;
        }
        QLabel[role="muted"] {
            color: %5;
        }
        QLineEdit, QComboBox {
            background-color: %6;
            color: %2;
            border: 1px solid %4;
            border-radius: 4px;
            padding: 4px 8px;
            min-height: 22px;
        }
        QLineEdit:focus, QComboBox:focus {
            border-color: %7;
        }
        QLineEdit[filterState="valid"] {
            border-color: %8;
        }
        QLineEdit[filterState="invalid"] {
            border-color: %9;
        }
        QComboBox::drop-down {
            border: none;
            width: 18px;
        }
        QComboBox QAbstractItemView {
            background-color: %3;
            color: %2;
            border: 1px solid %4;
            selection-background-color: %10;
            selection-color: %11;
        }
        QPushButton {
            background-color: %12;
            color: %2;
            border: 1px solid %4;
            border-radius: 4px;
            padding: 4px 10px;
            min-height: 22px;
        }
        QPushButton:hover {
            background-color: %13;
            border-color: %14;
        }
        QPushButton:pressed {
            background-color: %15;
        }
        QPushButton:checked {
            background-color: %16;
            border-color: %7;
            color: %17;
        }
        QPushButton[chip="true"] {
            padding: 2px 8px;
            min-height: 18px;
            font-size: 11px;
            border-radius: 3px;
        }
        QTableView, QListWidget {
            background-color: %18;
            alternate-background-color: %19;
            color: %2;
            border: 1px solid %4;
            border-radius: 4px;
            gridline-color: %20;
            selection-background-color: %10;
            selection-color: %11;
            outline: none;
        }
        QTableView::item, QListWidget::item {
            padding: 3px 6px;
        }
        QHeaderView::section {
            background-color: %21;
            color: %5;
            border: none;
            border-right: 1px solid %4;
            border-bottom: 1px solid %4;
            padding: 4px 8px;
            font-size: 11px;
            font-weight: 600;
        }
        QHeaderView::section:hover {
            color: %2;
            background-color: %22;
        }
        QTabWidget::pane {
            border: none;
            background-color: transparent;
        }
        QTabBar::tab {
            background-color: %23;
            color: %5;
            border: 1px solid %4;
            border-bottom: none;
            padding: 5px 12px;
            margin-right: 2px;
            border-top-left-radius: 4px;
            border-top-right-radius: 4px;
            font-size: 11px;
            font-weight: 600;
        }
        QTabBar::tab:selected {
            background-color: %24;
            color: %2;
            border-color: %14;
        }
        QSplitter::handle {
            background-color: %4;
        }
        QSplitter::handle:hover {
            background-color: %7;
        }
        QScrollBar:vertical {
            background: %18;
            width: 8px;
            margin: 0;
        }
        QScrollBar::handle:vertical {
            background: %25;
            border-radius: 4px;
            min-height: 24px;
        }
        QScrollBar::handle:vertical:hover {
            background: %26;
        }
        QScrollBar:horizontal {
            background: %18;
            height: 8px;
            margin: 0;
        }
        QScrollBar::handle:horizontal {
            background: %25;
            border-radius: 4px;
            min-width: 24px;
        }
        QScrollBar::add-line, QScrollBar::sub-line {
            height: 0;
            width: 0;
        }
        QToolTip {
            background-color: %3;
            color: %2;
            border: 1px solid %14;
            padding: 4px 6px;
        }
    )")
        .arg(canvas, text, card, border, textMuted, inputBg, accent, valid, invalid)
        .arg(selBg, selText, btnBg, btnHover, borderStrong, btnPressed, btnCheckedBg, btnCheckedText)
        .arg(tableBg, tableAlt, grid, headerBg, headerHover, tabIdle, tabSel, scrollHandle, scrollHover);
}

} // namespace

void applyAppTheme(QApplication* app, ThemeMode mode) {
    if (app == nullptr) {
        return;
    }
    if (QStyle* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) {
        app->setStyle(fusion);
    }

    const PaletteTokens& t = tokensFor(mode);
    QPalette pal;
    pal.setColor(QPalette::Window, t.canvas);
    pal.setColor(QPalette::WindowText, t.text);
    pal.setColor(QPalette::Base, t.surface);
    pal.setColor(QPalette::AlternateBase, t.surfaceAlt);
    pal.setColor(QPalette::ToolTipBase, t.elevated);
    pal.setColor(QPalette::ToolTipText, t.text);
    pal.setColor(QPalette::Text, t.text);
    pal.setColor(QPalette::Button, t.elevated);
    pal.setColor(QPalette::ButtonText, t.text);
    pal.setColor(QPalette::BrightText, mode == ThemeMode::Light ? QColor("#000000") : QColor("#ffffff"));
    pal.setColor(QPalette::Highlight, mode == ThemeMode::Light ? QColor("#dbeafe") : QColor("#253954"));
    pal.setColor(QPalette::HighlightedText, mode == ThemeMode::Light ? QColor("#0f172a") : QColor("#f2f6ff"));
    pal.setColor(QPalette::PlaceholderText, t.textMuted);

    app->setPalette(pal);
    app->setStyleSheet(buildStylesheet(mode));
}

void applyChartTheme(QChart* chart, ThemeMode mode) {
    if (chart == nullptr) {
        return;
    }
    const bool isLight = (mode == ThemeMode::Light);
    const QColor bg = isLight ? QColor("#ffffff") : QColor("#171a21");
    const QColor plotBg = isLight ? QColor("#fafbfd") : QColor("#14171d");
    const QColor grid = isLight ? QColor("#e3e8f0") : QColor("#232938");
    const QColor label = isLight ? QColor("#596375") : QColor("#8a93a6");

    chart->setBackgroundBrush(QBrush(bg));
    chart->setBackgroundVisible(true);
    chart->setPlotAreaBackgroundBrush(QBrush(plotBg));
    chart->setPlotAreaBackgroundVisible(true);

    QFont axisFont = chart->font();
    axisFont.setPointSize(9);

    for (QAbstractAxis* axis : chart->axes()) {
        axis->setLabelsFont(axisFont);
        axis->setLabelsColor(label);
        axis->setTitleBrush(QBrush(label));
        axis->setLinePen(QPen(grid, 1));
        axis->setGridLinePen(QPen(grid, 1));
        axis->setMinorGridLineVisible(false);
    }
}

QString stateColorHex(const QString& state, ThemeMode mode) {
    const bool isLight = (mode == ThemeMode::Light);
    if (state == QStringLiteral("ESTABLISHED")) {
        return isLight ? QStringLiteral("#1f7a4d") : QStringLiteral("#4db886");
    }
    if (state == QStringLiteral("SYN_SENT") || state == QStringLiteral("SYN_RECV")) {
        return isLight ? QStringLiteral("#9c6d12") : QStringLiteral("#d9a441");
    }
    if (state == QStringLiteral("RESET")) {
        return isLight ? QStringLiteral("#b53737") : QStringLiteral("#d96464");
    }
    if (state == QStringLiteral("FIN_WAIT") || state == QStringLiteral("CLOSED")) {
        return isLight ? QStringLiteral("#6a7385") : QStringLiteral("#7b8499");
    }
    return {};
}

QString directionColorHex(const QString& dir, ThemeMode mode) {
    const bool isLight = (mode == ThemeMode::Light);
    if (dir == QStringLiteral("OUT")) {
        return isLight ? QStringLiteral("#2563a8") : QStringLiteral("#5c9ce6");
    }
    if (dir == QStringLiteral("IN")) {
        return isLight ? QStringLiteral("#148080") : QStringLiteral("#3fb6b6");
    }
    return isLight ? QStringLiteral("#6a7385") : QStringLiteral("#8a93a6");
}

QColor alertColorForKind(const QString& kind, ThemeMode mode) {
    const bool isLight = (mode == ThemeMode::Light);
    if (kind == QStringLiteral("ICMP")) {
        return isLight ? QColor("#9c6d12") : QColor("#d9a441");
    }
    if (kind == QStringLiteral("ARP")) {
        return isLight ? QColor("#b53737") : QColor("#d96464");
    }
    return isLight ? QColor("#2563a8") : QColor("#5c9ce6");
}

QColor protocolColorForName(const QString& proto, ThemeMode mode) {
    const auto& colors = protocolColors(mode);
    if (proto == QStringLiteral("TCP")) return colors[0];
    if (proto == QStringLiteral("UDP")) return colors[1];
    if (proto == QStringLiteral("TLS")) return colors[2];
    if (proto == QStringLiteral("HTTP")) return colors[3];
    if (proto == QStringLiteral("DNS")) return colors[4];
    if (proto == QStringLiteral("ICMP") || proto == QStringLiteral("ICMPv6")) return colors[5];
    if (proto == QStringLiteral("SSH")) return colors[6];
    return tokensFor(mode).textMuted;
}

QIcon makeColorDotIcon(const QColor& color, bool filled, int sizePx) {
    constexpr qreal kScale = 2.0;
    const int px = static_cast<int>(sizePx * kScale);
    QPixmap pix(px, px);
    pix.fill(Qt::transparent);
    pix.setDevicePixelRatio(kScale);

    QPainter painter(&pix);
    painter.setRenderHint(QPainter::Antialiasing, true);
    const QRectF rect(1.5, 1.5, sizePx - 3.0, sizePx - 3.0);
    if (filled) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawEllipse(rect);
    } else {
        QPen pen(color, 1.4);
        painter.setPen(pen);
        painter.setBrush(Qt::NoBrush);
        painter.drawEllipse(rect);
    }
    return QIcon(pix);
}

} // namespace DitaTheme
