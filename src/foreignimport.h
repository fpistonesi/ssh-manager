#pragma once

#include "model.h"

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QStringList>
#include <QVariant>
#include <QVector>

// Sessions saved by other SSH clients, turned into connections.
namespace foreignimport {

// One PuTTY saved session: its name and the registry values (strings and
// DWORDs) as PuTTY stores them under Software\SimonTatham\PuTTY\Sessions.
struct PuttySession {
    QString name;
    QHash<QString, QVariant> values;
};

// "My%20server" -> "My server" (PuTTY escapes the registry key names).
QString unescapePuttyName(const QString &key);

#ifdef _WIN32
// The sessions of the current Windows user.
QVector<PuttySession> readPuttyRegistry(QString *error);
#endif

// A .reg file exported with regedit (UTF-16 or ANSI), so sessions can come
// from another computer or be imported on Linux.
QVector<PuttySession> parsePuttyRegFile(const QByteArray &data, QString *error);

// SSH sessions as connections. "Default Settings" and non-SSH protocols are
// skipped and reported in `warnings`, like .ppk keys (OpenSSH cannot read
// them) and options that have no equivalent yet. A host already in `current`
// with the same host, user and port keeps its id, so the import can update
// or skip it. An SSH proxy becomes a jump host.
ConnectionStore fromPutty(const QVector<PuttySession> &sessions, const ConnectionStore &current,
                          QStringList *warnings);

} // namespace foreignimport
