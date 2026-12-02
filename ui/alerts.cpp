#include "mainwindow.h"
#include "../ui_mainwindow.h"

#include <QDateTime>
#include <QListWidgetItem>

void MainWindow::addOrUpdateAlert(const QString& key,
                                  const QString& kind,
                                  const QString& sourceIp,
                                  const QString& text) {
    const QString timeStr = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    const QString fullLine = QString("[%1] %2").arg(timeStr, text);
    const QColor indicatorColor = DitaTheme::alertColorForKind(kind, themeMode_);

    auto it = alertItems_.find(key);
    if (it != alertItems_.end() && it.value() != nullptr) {
        it.value()->setText(fullLine);
        it.value()->setToolTip(QStringLiteral("Double-click to filter flows by ") + sourceIp);
        it.value()->setForeground(indicatorColor);
        return;
    }

    while (ui->Alerts_list->count() >= kMaxAlertEntries) {
        QListWidgetItem* oldest = ui->Alerts_list->takeItem(ui->Alerts_list->count() - 1);
        if (oldest != nullptr) {
            const QString oldestKey = oldest->data(Qt::UserRole).toString();
            alertItems_.remove(oldestKey);
            delete oldest;
        }
    }

    auto* item = new QListWidgetItem(fullLine);
    item->setToolTip(QStringLiteral("Double-click to filter flows by ") + sourceIp);
    item->setData(Qt::UserRole, key);
    item->setData(Qt::UserRole + 1, sourceIp);
    item->setData(Qt::UserRole + 2, kind);
    item->setForeground(indicatorColor);
    ui->Alerts_list->insertItem(0, item);
    alertItems_.insert(key, item);

    ui->railTabs->setTabText(0, QString("Alerts (%1)").arg(ui->Alerts_list->count()));
}

void MainWindow::refreshAlertColors() {
    for (int i = 0; i < ui->Alerts_list->count(); ++i) {
        QListWidgetItem* item = ui->Alerts_list->item(i);
        if (item == nullptr) {
            continue;
        }
        const QString kind = item->data(Qt::UserRole + 2).toString();
        item->setForeground(DitaTheme::alertColorForKind(kind, themeMode_));
    }
}

void MainWindow::updateAlertsTabPing(const QString& source, const QString& detail) {
    addOrUpdateAlert("ICMP:" + source, QStringLiteral("ICMP"), source,
                     QString("ICMP %1 — %2").arg(source, detail));
}

void MainWindow::updateAlertsTabSSH(const QString& source, const QString& status) {
    addOrUpdateAlert("SSH:" + source, QStringLiteral("SSH"), source,
                     QString("SSH %1 — %2").arg(source, status));
}

void MainWindow::updateAlertsTabArp(const QString& ip, const QString& detail) {
    addOrUpdateAlert("ARP:" + ip, QStringLiteral("ARP"), ip,
                     QString("ARP %1 — %2").arg(ip, detail));
}

void MainWindow::clearAlerts() {
    ui->Alerts_list->clear();
    alertItems_.clear();
    ui->railTabs->setTabText(0, QStringLiteral("Alerts (0)"));
}
