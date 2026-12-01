#include "vaultbackup.h"

#include "paths.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSettings>

#include <algorithm>

namespace vaultbackup {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("vaultbackup", text);
}

const QString kTimeFormat = QStringLiteral("yyyyMMdd-HHmmss");

QByteArray readAll(const QString &path, bool *ok)
{
    QFile file(path);
    *ok = file.open(QIODevice::ReadOnly);
    return *ok ? file.readAll() : QByteArray();
}

} // namespace

bool enabled()
{
    return QSettings().value(QStringLiteral("backup/enabled"), true).toBool();
}

void setEnabled(bool on)
{
    QSettings().setValue(QStringLiteral("backup/enabled"), on);
}

int keep()
{
    return qBound(1, QSettings().value(QStringLiteral("backup/keep"), 10).toInt(), 365);
}

void setKeep(int count)
{
    QSettings().setValue(QStringLiteral("backup/keep"), qBound(1, count, 365));
}

QString defaultFolder()
{
    return QFileInfo(paths::vaultFile()).absoluteDir().filePath(QStringLiteral("backups"));
}

QString folder()
{
    const QString stored = QSettings().value(QStringLiteral("backup/folder")).toString().trimmed();
    return stored.isEmpty() ? defaultFolder() : stored;
}

void setFolder(const QString &path)
{
    QSettings().setValue(QStringLiteral("backup/folder"), path.trimmed());
}

QVector<Entry> list(const QString &dir)
{
    static const QRegularExpression name(QStringLiteral("^vault-(\\d{8}-\\d{6})(?:-(\\d+))?\\.db$"));
    QVector<QPair<Entry, int>> found; // entry, same-second sequence (1, 2, 3...)
    for (const QFileInfo &info : QDir(dir).entryInfoList(QDir::Files | QDir::NoSymLinks)) {
        const QRegularExpressionMatch match = name.match(info.fileName());
        if (!match.hasMatch())
            continue;
        Entry entry;
        entry.path = info.absoluteFilePath();
        entry.time = QDateTime::fromString(match.captured(1), kTimeFormat);
        entry.size = info.size();
        const int sequence = match.captured(2).isEmpty() ? 1 : match.captured(2).toInt();
        if (entry.time.isValid())
            found.append({entry, sequence});
    }
    std::sort(found.begin(), found.end(), [](const auto &a, const auto &b) {
        return a.first.time != b.first.time ? a.first.time > b.first.time : a.second > b.second;
    });
    QVector<Entry> entries;
    for (const auto &item : std::as_const(found))
        entries.append(item.first);
    return entries;
}

int prune(const QString &dir, int count)
{
    const QVector<Entry> entries = list(dir);
    int removed = 0;
    for (int i = qMax(1, count); i < entries.size(); ++i) {
        if (QFile::remove(entries.at(i).path))
            ++removed;
    }
    return removed;
}

QString makeIfDue(const QString &vaultPath, const QString &dir, int count, qint64 minAgeSeconds,
                  bool force, QString *error)
{
    bool ok = false;
    const QByteArray current = readAll(vaultPath, &ok);
    if (!ok || current.isEmpty())
        return QString(); // nothing to protect yet

    const QVector<Entry> entries = list(dir);
    if (!entries.isEmpty()) {
        const Entry &newest = entries.first();
        if (!force && newest.time.secsTo(QDateTime::currentDateTime()) < minAgeSeconds)
            return QString();
        bool readOk = false;
        if (newest.size == current.size() && readAll(newest.path, &readOk) == current && readOk)
            return QString(); // unchanged since the last backup
    }

    if (!QDir().mkpath(dir)) {
        if (error)
            *error = tr("Impossibile creare la cartella dei backup %1.").arg(QDir::toNativeSeparators(dir));
        return QString();
    }
    // Several backups in the same second are numbered after the highest
    // existing one (not the first free name: rotation may have freed a
    // lower one, which would then sort as older).
    const QString stamp = QStringLiteral("vault-") + QDateTime::currentDateTime().toString(kTimeFormat);
    int sequence = 0;
    const QRegularExpression sameSecond(QLatin1Char('^') + QRegularExpression::escape(stamp)
                                        + QStringLiteral("(?:-(\\d+))?\\.db$"));
    for (const QString &name : QDir(dir).entryList(QDir::Files)) {
        const QRegularExpressionMatch match = sameSecond.match(name);
        if (match.hasMatch())
            sequence = qMax(sequence, match.captured(1).isEmpty() ? 1 : match.captured(1).toInt());
    }
    const QString path = QDir(dir).filePath(sequence == 0 ? stamp + QStringLiteral(".db")
                                                          : stamp + QStringLiteral("-%1.db").arg(sequence + 1));

    QSaveFile out(path);
    if (!out.open(QIODevice::WriteOnly) || out.write(current) != current.size() || !out.commit()) {
        if (error)
            *error = tr("Impossibile scrivere il backup %1.").arg(QDir::toNativeSeparators(path));
        return QString();
    }
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    prune(dir, count);
    return path;
}

bool restore(const QString &backupPath, const QString &vaultPath, QString *error)
{
    bool ok = false;
    const QByteArray data = readAll(backupPath, &ok);
    if (!ok || data.isEmpty()) {
        if (error)
            *error = tr("Impossibile leggere %1.").arg(QDir::toNativeSeparators(backupPath));
        return false;
    }
    QSaveFile out(vaultPath);
    if (!out.open(QIODevice::WriteOnly) || out.write(data) != data.size() || !out.commit()) {
        if (error)
            *error = tr("Impossibile sostituire l'archivio %1.").arg(QDir::toNativeSeparators(vaultPath));
        return false;
    }
    QFile::setPermissions(vaultPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    return true;
}

} // namespace vaultbackup
