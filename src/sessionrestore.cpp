#include "sessionrestore.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSettings>

namespace sessionrestore {

namespace {
constexpr int kMaxEntries = 64;
const char *const kListKey = "sessions/lastOpen";
const char *const kOfferKey = "sessions/offerRestore";
} // namespace

QString encode(const QList<Entry> &entries)
{
    QJsonArray array;
    for (const Entry &entry : entries) {
        QJsonObject object{{QStringLiteral("id"), entry.connectionId}};
        if (!entry.tmuxSession.isEmpty())
            object.insert(QStringLiteral("tmux"), entry.tmuxSession);
        array.append(object);
    }
    return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
}

QList<Entry> decode(const QString &text)
{
    QList<Entry> entries;
    const QJsonDocument document = QJsonDocument::fromJson(text.toUtf8());
    if (!document.isArray())
        return entries;
    for (const QJsonValue &value : document.array()) {
        const QJsonObject object = value.toObject();
        Entry entry{object.value(QStringLiteral("id")).toString().trimmed(),
                    object.value(QStringLiteral("tmux")).toString().trimmed()};
        // Two windows on the same connection are legitimate: no dedup.
        if (entry.connectionId.isEmpty())
            continue;
        entries.append(entry);
        if (entries.size() >= kMaxEntries)
            break;
    }
    return entries;
}

void save(const QList<Entry> &entries)
{
    QSettings settings;
    if (entries.isEmpty())
        settings.remove(QLatin1String(kListKey));
    else
        settings.setValue(QLatin1String(kListKey), encode(entries));
}

QList<Entry> load()
{
    return decode(QSettings().value(QLatin1String(kListKey)).toString());
}

bool offerEnabled()
{
    return QSettings().value(QLatin1String(kOfferKey), true).toBool();
}

void setOfferEnabled(bool on)
{
    QSettings().setValue(QLatin1String(kOfferKey), on);
}

} // namespace sessionrestore
