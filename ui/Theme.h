#ifndef DITA_THEME_H
#define DITA_THEME_H

#include <QChart>
#include <QColor>
#include <QIcon>
#include <QString>
#include <array>

class QApplication;

enum class ThemeMode {
    Dark = 0,
    Light = 1
};

namespace DitaTheme {

struct PaletteTokens {
    QColor canvas;
    QColor surface;
    QColor surfaceAlt;
    QColor elevated;
    QColor border;
    QColor text;
    QColor textMuted;
    QColor accent;
    QColor ok;
    QColor warn;
    QColor danger;
};

const PaletteTokens& tokensFor(ThemeMode mode);
const std::array<QColor, 7>& protocolColors(ThemeMode mode = ThemeMode::Dark);

void applyAppTheme(QApplication* app, ThemeMode mode);
void applyChartTheme(QChart* chart, ThemeMode mode);
QString stateColorHex(const QString& state, ThemeMode mode);
QString directionColorHex(const QString& dir, ThemeMode mode);
QColor alertColorForKind(const QString& kind, ThemeMode mode);
QColor protocolColorForName(const QString& proto, ThemeMode mode);
QIcon makeColorDotIcon(const QColor& color, bool filled = true, int sizePx = 10);

} // namespace DitaTheme

#endif // DITA_THEME_H
