#pragma once

#include "model.h"

#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVector>

// A fully resolved ssh invocation: program, argv and environment for the
// terminal's child process, plus temporary files to delete afterwards.
struct SshPlan {
    bool valid = false;
    QString error;
    QString program;
    QStringList args;
    QStringList environment;
    QString askpassFile;
    QStringList temporaryFiles;
};

// A resolved "ssh -s <host> sftp" invocation for file transfers. It uses the
// same options, credentials and temporary files as a terminal session.
struct SftpPlan {
    bool valid = false;
    QString error;
    QString program;
    QStringList args;
    QStringList environment;
    QStringList temporaryFiles;
};

// jumpChain[0] is the jump host closest to the destination, followed by the
// jump host of that jump host, and so on.
SshPlan buildSshPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                     const QString &runtimeDir);
// Background tunnels only: "ssh -N" with ExitOnForwardFailure, no terminal.
// Fails when the connection has no enabled tunnel.
SshPlan buildTunnelPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                        const QString &runtimeDir);
// Non-interactive command execution ("ssh -T host <command>"): no terminal,
// no tunnels, no startup command. The remote command is appended by the
// caller (see RemoteRun).
SshPlan buildCommandPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                         const QString &runtimeDir);
SftpPlan buildSftpPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                       const QString &runtimeDir);

QString expandUserPath(const QString &path);

namespace tmux {

// "sshm-" plus the connection name reduced to letters, digits, '-' and '_'.
QString baseName(const QString &connectionName);

// The remote command of a tmux session: attach to `session` or create it
// (running `startup` first, if any, then a login shell); without tmux on the
// server, a notice and a plain login shell. Run through "sh -c", so the login
// shell's syntax does not matter. `followDirectory`: the shells report their
// folder (osc7::promptCommand), through tmux's passthrough; windows opened
// later start through osc7::remoteCommand (session option default-command).
QString remoteCommand(const QString &session, const QString &startup,
                      bool followDirectory = false);

// "tmux kill-session -t <session>", for a non-interactive ssh.
QString killCommand(const QString &session);

} // namespace tmux

// "Follow the terminal folder": the remote shell reports its folder with
// OSC 7 (ESC ] 7 ; file://host/path BEL) at every prompt.
namespace osc7 {

// The PROMPT_COMMAND that reports the folder (bash; '%', '#' and '?'
// percent-encoded so the URL parses).
QString promptCommand();

// sh script that exports it, runs `startup` (if any) and then the login shell.
// bash and zsh get the report from a temporary rc file / ZDOTDIR read after
// the user's startup files, so a .bashrc that assigns PROMPT_COMMAND does not
// drop it; other shells only have the exported PROMPT_COMMAND.
QString shellScript(const QString &startup);

// shellScript() through "sh -c", so the login shell's syntax does not matter.
QString remoteCommand(const QString &startup);

// Host and path of a reported URL; false unless it is a file:// URL with an
// absolute path.
bool parse(const QUrl &url, QString *host, QString *path);

} // namespace osc7

// Extra "-o" options of a connection (SshOptions::extra).
namespace sshoptions {

// "Key=value" or "Key value". Rejects options that run local programs or load
// libraries (ProxyCommand, LocalCommand, PKCS11Provider...) and the ones SSH
// Manager sets itself (host key checking, host, user, port, jump host): the
// options may come from an archive someone else made. On success `normalized`
// is "Key=value".
bool validate(const QString &option, QString *normalized, QString *error);

// The "-o" arguments for all of them; false with `error` at the first invalid one.
bool toArguments(const QStringList &options, QStringList *arguments, QString *error);

// X11 display used on Windows (setting "ssh/x11Display", default localhost:0.0).
QString x11Display();

} // namespace sshoptions

// Ad-hoc destination for the quick-connect palette. No credentials are stored:
// ssh prompts in the terminal (or uses the agent).
SshPlan buildQuickSshPlan(const QString &user, const QString &host, quint16 port);

// Parses "host", "user@host", "host:port" or "user@host:port". A bare word is
// only accepted as host when an explicit user is present, so palette filtering
// does not turn every query into a connection attempt.
bool parseQuickTarget(const QString &text, QString *user, QString *host, quint16 *port,
                      QString *normalized = nullptr);
