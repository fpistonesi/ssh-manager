#pragma once

#include <QDateTime>
#include <QString>
#include <QVector>

// Automatic copies of the encrypted vault file. A backup is the vault file as
// it is on disk, so it holds nothing that is not already encrypted, and it
// opens with the master password that was valid when it was made.
namespace vaultbackup {

struct Entry {
    QString path;
    QDateTime time; // from the file name
    qint64 size = 0;
};

// Settings ("backup/..."): on by default, 10 copies, in <vault folder>/backups.
bool enabled();
void setEnabled(bool enabled);
int keep();
void setKeep(int count);
QString folder(); // the configured folder or defaultFolder()
QString defaultFolder();
void setFolder(const QString &folder); // empty: back to the default

// The backups in `folder`, newest first ("vault-yyyyMMdd-HHmmss.db" only).
QVector<Entry> list(const QString &folder);

// Copies `vaultPath` to `folder` unless the newest backup is younger than
// `minAgeSeconds` (ignored when `force`) or has the same contents; then keeps
// only the `keep` newest. Returns the new backup, or an empty string when
// none was needed or on error (`error` set).
QString makeIfDue(const QString &vaultPath, const QString &folder, int keep, qint64 minAgeSeconds,
                  bool force, QString *error);

// Deletes the oldest backups beyond `keep`; returns how many.
int prune(const QString &folder, int keep);

// Replaces `vaultPath` with `backupPath` in one step (the old file stays if
// writing fails).
bool restore(const QString &backupPath, const QString &vaultPath, QString *error);

} // namespace vaultbackup
