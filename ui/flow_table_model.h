#ifndef DITA_FLOW_TABLE_MODEL_H
#define DITA_FLOW_TABLE_MODEL_H

#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <vector>

#include "core/analyzer/FlowTypes.h"
#include "ui/Theme.h"

class FlowTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column {
        ColProto = 0,
        ColDir,
        ColSource,
        ColDest,
        ColState,
        ColPackets,
        ColBytes,
        ColInspection,
        ColCount
    };

    static constexpr int SortRole = Qt::UserRole;
    static constexpr int IdentityRole = Qt::UserRole + 1;

    explicit FlowTableModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    int columnCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override;

    void setFlows(std::vector<FlowSnapshot>&& flows);
    void clear();
    void setThemeMode(ThemeMode mode);

    const FlowSnapshot* flowAt(int row) const;
    int findRowByIdentity(const QString& id) const;
    static QString identityFor(const FlowSnapshot& f);

private:
    static QString formatBytes(uint64_t bytes);
    static QString formatEndpoint(const std::string& ip, uint16_t port);

    std::vector<FlowSnapshot> flows_;
    ThemeMode theme_ = ThemeMode::Dark;
};

class FlowFilterProxyModel : public QSortFilterProxyModel {
    Q_OBJECT
public:
    explicit FlowFilterProxyModel(QObject* parent = nullptr);
    void setSearchText(const QString& text);
    void setProtocolFilter(const QString& proto);

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex& sourceParent) const override;

private:
    QString search_;
    QString protocolFilter_;
};

#endif // DITA_FLOW_TABLE_MODEL_H
