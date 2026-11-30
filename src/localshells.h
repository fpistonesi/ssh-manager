#pragma once

#include <QString>
#include <QStringList>
#include <QVector>

// Shells installed on this computer, for the local terminal.
namespace localshells {

struct Shell {
    QString id;      // stable key for the settings: "cmd", "powershell", "wsl:Ubuntu"...
    QString name;    // shown in menus and as the session title
    QString program; // absolute path when known
    QStringList args;
};

// Windows: Command Prompt, Windows PowerShell, PowerShell 7, one entry per WSL
// distribution and Git Bash, when installed. Elsewhere: the login shell and
// the shells listed in /etc/shells. Detected once (WSL takes a moment), then
// cached; `refresh` detects again.
const QVector<Shell> &available(bool refresh = false);

// The shell opened by "Local terminal" (setting "terminal/localShell"); the
// first available one when the setting is empty or that shell is gone.
Shell defaultShell();
void setDefaultShellId(const QString &id);

// The available shell with this id, or the default one.
Shell find(const QString &id);

#ifdef _WIN32
// Parses the output of "wsl.exe --list --quiet" (UTF-16LE), skipping Docker's
// internal distributions. Exposed for tests.
QStringList parseWslList(const QByteArray &output);
#else
// Parses /etc/shells. Exposed for tests.
QStringList parseEtcShells(const QByteArray &contents);
#endif

} // namespace localshells
