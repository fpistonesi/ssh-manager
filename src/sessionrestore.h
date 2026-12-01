#pragma once

#include <QList>
#include <QString>

// The SSH sessions open in the window, kept up to date in the settings while
// the app runs, so that after a restart (or a crash) they can be offered for
// reopening. Only connection ids and tmux session names are stored: no host
// names, users or credentials.
namespace sessionrestore {

struct Entry {
    QString connectionId;
    QString tmuxSession; // empty when the session does not use tmux

    bool operator==(const Entry &other) const
    {
        return connectionId == other.connectionId && tmuxSession == other.tmuxSession;
    }
};

QString encode(const QList<Entry> &entries);
QList<Entry> decode(const QString &text); // skips malformed items, keeps at most 64

// Settings key "sessions/lastOpen" and toggle "sessions/offerRestore" (default on).
void save(const QList<Entry> &entries);
QList<Entry> load();
bool offerEnabled();
void setOfferEnabled(bool on);

} // namespace sessionrestore
