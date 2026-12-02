#include <QApplication>
#include <QCommandLineOption>
#include <QCommandLineParser>
#include <QGuiApplication>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <iostream>

#include "DevHandler.h"
#include "core/metrics/Capabilities.h"
#include "mainwindow.h"
#include "ui/Theme.h"

int main(int argc, char* argv[]) {
    QApplication a(argc, argv);
    QApplication::setApplicationName(QStringLiteral("Dita"));
#ifdef DITA_VERSION
    QApplication::setApplicationVersion(QStringLiteral(DITA_VERSION));
#else
    QApplication::setApplicationVersion(QStringLiteral("2.0.0"));
#endif
    QApplication::setOrganizationName(QStringLiteral("Dita"));
    QGuiApplication::setDesktopFileName(QStringLiteral("dita"));

    QCommandLineParser parser;
    parser.setApplicationDescription(
        QStringLiteral("Lightweight Linux network monitor and packet analyzer."));
    const QCommandLineOption helpOpt = parser.addHelpOption();
    const QCommandLineOption versionOpt = parser.addVersionOption();
    const QCommandLineOption ifaceOpt(
        QStringList{QStringLiteral("i"), QStringLiteral("interface")},
        QStringLiteral("Network interface to capture on."),
        QStringLiteral("name"));
    const QCommandLineOption bpfOpt(
        QStringList{QStringLiteral("f"), QStringLiteral("bpf")},
        QStringLiteral("Initial BPF capture filter expression."),
        QStringLiteral("expr"));
    const QCommandLineOption noPromiscOpt(
        QStringLiteral("no-promisc"),
        QStringLiteral("Disable promiscuous mode on the capture device."));
    const QCommandLineOption checkCapsOpt(
        QStringLiteral("check-caps"),
        QStringLiteral("Check required/optional Linux capabilities and exit."));
    const QCommandLineOption allowNoCaptureOpt(
        QStringLiteral("allow-no-capture"),
        QStringLiteral("Launch the UI in read-only mode even if cap_net_raw is missing."));
    const QCommandLineOption themeOpt(
        QStringLiteral("theme"),
        QStringLiteral("Color theme: dark or light."),
        QStringLiteral("mode"));

    parser.addOption(ifaceOpt);
    parser.addOption(bpfOpt);
    parser.addOption(noPromiscOpt);
    parser.addOption(checkCapsOpt);
    parser.addOption(allowNoCaptureOpt);
    parser.addOption(themeOpt);

    if (!parser.parse(a.arguments())) {
        std::cerr << "Error: " << parser.errorText().toStdString() << "\n\n"
                  << parser.helpText().toStdString();
        return 2;
    }
    if (parser.isSet(helpOpt)) {
        parser.showHelp(0);
    }
    if (parser.isSet(versionOpt)) {
        parser.showVersion();
    }
    if (!parser.positionalArguments().isEmpty()) {
        std::cerr << "Error: unexpected argument(s): "
                  << parser.positionalArguments().join(QStringLiteral(", ")).toStdString()
                  << "\n\n"
                  << parser.helpText().toStdString();
        return 2;
    }

    const CapabilityStatus capStatus = DitaCaps::queryProcessCapabilities();
    const std::string binPath = QCoreApplication::applicationFilePath().toStdString();

    if (parser.isSet(checkCapsOpt)) {
        if (capStatus.hasAllCapabilities()) {
            std::cout << "All required and optional capabilities are present.\n";
            return 0;
        }
        const std::string report = DitaCaps::formatCapabilityReport(capStatus, binPath);
        if (capStatus.hasCaptureAccess()) {
            std::cout << "Packet capture available (some optional flags missing):\n"
                      << report;
            return 0;
        }
        std::cerr << report;
        return 1;
    }

    DitaLaunchOptions launchOpts;
    launchOpts.capStatus = capStatus;
    launchOpts.promiscuous = !parser.isSet(noPromiscOpt);

    QSettings settings;
    const int savedTheme = settings.value(QStringLiteral("ui/theme"),
                                          static_cast<int>(ThemeMode::Dark)).toInt();
    ThemeMode activeTheme = (savedTheme == static_cast<int>(ThemeMode::Light))
                                ? ThemeMode::Light
                                : ThemeMode::Dark;

    if (parser.isSet(themeOpt)) {
        const QString val = parser.value(themeOpt).trimmed().toLower();
        if (val == QStringLiteral("dark")) {
            activeTheme = ThemeMode::Dark;
        } else if (val == QStringLiteral("light")) {
            activeTheme = ThemeMode::Light;
        } else {
            std::cerr << "Error: invalid --theme '" << val.toStdString()
                      << "' (expected 'dark' or 'light').\n";
            return 2;
        }
        launchOpts.themeMode = activeTheme;
        launchOpts.hasThemeOverride = true;
    }

    if (parser.isSet(ifaceOpt)) {
        const QString requestedIface = parser.value(ifaceOpt).trimmed();
        DevHandler probe;
        const auto devs = probe.get_dev_list();
        bool found = false;
        for (const auto& d : devs) {
            if (d == requestedIface.toStdString()) {
                found = true;
                break;
            }
        }
        if (!found) {
            std::cerr << "Error: unknown network interface '" << requestedIface.toStdString()
                      << "'.\nAvailable interfaces:";
            if (devs.empty()) {
                std::cerr << " (none)";
            } else {
                for (const auto& d : devs) {
                    std::cerr << " " << d;
                }
            }
            std::cerr << "\n";
            return 2;
        }
        launchOpts.interfaceName = requestedIface;
    }

    if (parser.isSet(bpfOpt)) {
        const QString bpfExpr = parser.value(bpfOpt).trimmed();
        std::string bpfErr;
        if (!DevHandler::validateBpfSyntax(bpfExpr.toStdString(), bpfErr)) {
            std::cerr << "Error: invalid --bpf filter '" << bpfExpr.toStdString()
                      << "': " << bpfErr << "\n";
            return 2;
        }
        launchOpts.bpfFilter = bpfExpr;
    }

    DitaTheme::applyAppTheme(&a, activeTheme);

    if (!capStatus.hasCaptureAccess() && !parser.isSet(allowNoCaptureOpt)) {
        const std::string report = DitaCaps::formatCapabilityReport(capStatus, binPath);
        std::cerr << report;

        QMessageBox dialog;
        dialog.setWindowTitle(QStringLiteral("Dita — Missing Capture Capabilities"));
        dialog.setIcon(QMessageBox::Critical);
        dialog.setText(QStringLiteral(
            "Required packet-capture capability (cap_net_raw) is missing."));
        dialog.setInformativeText(QString::fromStdString(report));

        QPushButton* quitBtn = dialog.addButton(QStringLiteral("Quit"),
                                                QMessageBox::RejectRole);
        QPushButton* readOnlyBtn = dialog.addButton(QStringLiteral("Continue Read-Only"),
                                                    QMessageBox::AcceptRole);
        dialog.setDefaultButton(quitBtn);
        dialog.exec();
        if (dialog.clickedButton() != readOnlyBtn) {
            return 1;
        }
    }

    MainWindow window(launchOpts);
    window.show();
    return QApplication::exec();
}
