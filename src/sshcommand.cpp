#include "sshcommand.h"

#include "crypto.h"
#include "paths.h"
#include "snippets.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <QUuid>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace {

#ifdef _WIN32
// OpenSSH for Windows does not run ProxyCommand through a shell: the expanded
// string is handed to CreateProcessW as a command line, so arguments follow
// the CommandLineToArgvW rules (double quotes, backslash escaping) and single
// quotes are not special.
QString shellQuote(const QString &value)
{
    if (!value.isEmpty()
        && !value.contains(QRegularExpression(QStringLiteral("[\\s\"]"))))
        return value;

    QString quoted = QStringLiteral("\"");
    int backslashes = 0;
    for (const QChar c : value) {
        if (c == QLatin1Char('\\')) {
            ++backslashes;
            continue;
        }
        if (c == QLatin1Char('"'))
            quoted += QString(backslashes * 2 + 1, QLatin1Char('\\'));
        else
            quoted += QString(backslashes, QLatin1Char('\\'));
        quoted += c;
        backslashes = 0;
    }
    quoted += QString(backslashes * 2, QLatin1Char('\\'));
    quoted += QLatin1Char('"');
    return quoted;
}

// Path values inside "-o Option=value": OpenSSH splits some of them (e.g.
// UserKnownHostsFile accepts a list) on whitespace, and Windows profile paths
// may contain spaces ("C:/Users/Mario Rossi/...").
QString optionPath(const QString &path)
{
    return path.contains(QLatin1Char(' ')) ? QLatin1Char('"') + path + QLatin1Char('"') : path;
}

QString sshExecutable()
{
    // OpenSSH client shipped with Windows 10/11 (optional feature, on by default).
    QString exe = QStandardPaths::findExecutable(QStringLiteral("ssh"));
    if (exe.isEmpty()) {
        const QString builtin = qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"))
                                + QStringLiteral("\\System32\\OpenSSH\\ssh.exe");
        if (QFileInfo::exists(builtin))
            exe = builtin;
    }
    return exe.isEmpty() ? QStringLiteral("ssh.exe") : QDir::toNativeSeparators(exe);
}
#else
QString shellQuote(const QString &value)
{
    QString escaped = value;
    escaped.replace(QLatin1Char('\''), QLatin1String("'\\''"));
    return QLatin1Char('\'') + escaped + QLatin1Char('\'');
}

QString optionPath(const QString &path)
{
    return path;
}

QString sshExecutable()
{
    const QString exe = QStandardPaths::findExecutable(QStringLiteral("ssh"));
    return exe.isEmpty() ? QStringLiteral("/usr/bin/ssh") : exe;
}
#endif

bool safeHostToken(const QString &value)
{
    static const QRegularExpression re(QStringLiteral("^[A-Za-z0-9._:\\[\\]%-]+$"));
    return !value.isEmpty() && re.match(value).hasMatch();
}

bool parsePort(const QString &text, quint16 *port)
{
    bool ok = false;
    const uint value = text.toUInt(&ok);
    if (!ok || value == 0 || value > 65535)
        return false;
    *port = static_cast<quint16>(value);
    return true;
}

QStringList authOptions(const Connection &connection)
{
    // With a second factor the server asks for it after the key
    // ("AuthenticationMethods publickey,keyboard-interactive", or a password
    // with publickey,password): keep those methods available.
    const QString keyMethods = connection.otp == OtpMode::None
                                   ? QStringLiteral("PreferredAuthentications=publickey")
                                   : QStringLiteral("PreferredAuthentications=publickey,"
                                                    "keyboard-interactive,password");
    QStringList options;
    switch (connection.auth) {
    case AuthType::KeyFile:
        options << QStringLiteral("-o") << keyMethods
                << QStringLiteral("-o") << QStringLiteral("IdentitiesOnly=yes");
        if (!connection.keyPath.trimmed().isEmpty())
            options << QStringLiteral("-i") << expandUserPath(connection.keyPath);
        break;
    case AuthType::Password:
        options << QStringLiteral("-o")
                << QStringLiteral("PreferredAuthentications=password,keyboard-interactive");
        break;
    case AuthType::Agent:
        options << QStringLiteral("-o") << keyMethods;
        break;
    }
    return options;
}

// Options for every ssh process of a connection (destination or jump host):
// host key checking, timeouts, keepalive and the connection's extra options
// (already checked by validTargets()).
QStringList commonOptions(const Connection &connection)
{
    QStringList options = {
        QStringLiteral("-o"),
        QStringLiteral("UserKnownHostsFile=") + optionPath(paths::knownHostsFile()),
        // Unknown hosts are confirmed explicitly: the askpass helper shows
        // the key fingerprint (see confirmHostKey()).
        QStringLiteral("-o"), QStringLiteral("StrictHostKeyChecking=ask"),
        QStringLiteral("-o"), QStringLiteral("ConnectTimeout=20"),
        // The askpass helper sends a stored secret only once per ssh
        // process and asks the user for any further attempt (wrong
        // password, mistyped code), so retries never replay a bad secret.
        QStringLiteral("-o"), QStringLiteral("NumberOfPasswordPrompts=3")};
    if (connection.ssh.keepAliveSeconds > 0) {
        options << QStringLiteral("-o")
                << QStringLiteral("ServerAliveInterval=%1").arg(connection.ssh.keepAliveSeconds)
                << QStringLiteral("-o") << QStringLiteral("ServerAliveCountMax=3");
    }
    QStringList extra;
    QString ignored;
    if (sshoptions::toArguments(connection.ssh.extra, &extra, &ignored))
        options << extra;
    return options;
}

QString hopCommand(const QString &ssh, const Connection &hop, const QString &nestedProxy)
{
    QStringList args = commonOptions(hop);
    args << authOptions(hop);
    if (!nestedProxy.isEmpty())
        args << QStringLiteral("-o") << QStringLiteral("ProxyCommand=") + nestedProxy;
    if (hop.port != 22)
        args << QStringLiteral("-p") << QString::number(hop.port);
    args << QStringLiteral("-W") << QStringLiteral("%h:%p");
    args << hop.user + QLatin1Char('@') + hop.host;

    QStringList quoted;
    quoted.reserve(args.size());
    for (const QString &arg : args)
        quoted << shellQuote(arg);
#ifdef _WIN32
    // the ssh path itself may contain spaces (e.g. C:\Program Files\OpenSSH)
    return shellQuote(ssh) + QLatin1Char(' ') + quoted.join(QLatin1Char(' '));
#else
    return ssh + QLatin1Char(' ') + quoted.join(QLatin1Char(' '));
#endif
}

QString bracketHost(const QString &host)
{
    return host.contains(QLatin1Char(':')) ? QLatin1Char('[') + host + QLatin1Char(']') : host;
}

// "[bind:]port" with an optional bind address.
QString bindSpec(const QString &address, quint16 port)
{
    const QString trimmed = address.trimmed();
    return (trimmed.isEmpty() ? QString() : bracketHost(trimmed) + QLatin1Char(':'))
           + QString::number(port);
}

// Appends the -L/-R/-D option for one tunnel, or explains what is missing.
bool appendTunnel(const TunnelConfig &tunnel, const QString &connectionName, QStringList *args,
                  QString *error)
{
    const QString remoteHost = tunnel.remoteHost.trimmed();
    QString localHost = tunnel.localAddress.trimmed();

    switch (tunnel.type) {
    case TunnelType::Local:
        if (tunnel.localPort == 0 || tunnel.remotePort == 0 || remoteHost.isEmpty())
            break;
        *args << QStringLiteral("-L")
              << bindSpec(localHost, tunnel.localPort) + QLatin1Char(':') + bracketHost(remoteHost)
                     + QLatin1Char(':') + QString::number(tunnel.remotePort);
        return true;
    case TunnelType::Remote:
        // Listen on the server, connect to localAddress:localPort from here.
        if (tunnel.localPort == 0 || tunnel.remotePort == 0)
            break;
        if (localHost.isEmpty())
            localHost = QStringLiteral("localhost");
        *args << QStringLiteral("-R")
              << bindSpec(remoteHost, tunnel.remotePort) + QLatin1Char(':') + bracketHost(localHost)
                     + QLatin1Char(':') + QString::number(tunnel.localPort);
        return true;
    case TunnelType::Dynamic:
        if (tunnel.localPort == 0)
            break;
        *args << QStringLiteral("-D") << bindSpec(localHost, tunnel.localPort);
        return true;
    }
    *error = QStringLiteral("Tunnel incompleto: controlla porte e host di \"%1\".").arg(connectionName);
    return false;
}

bool writePrivateFile(const QString &path, const QByteArray &contents)
{
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return false;
    file.write(contents);
    file.close();
    return QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner);
}

// Embedded keys never touch the configuration directory: they are written to a
// 0600 file inside the 0700 runtime directory and removed with the session.
bool materializeKey(Connection &connection, const QString &runtimeDir, QStringList *files,
                    QString *error)
{
    if (connection.auth != AuthType::KeyFile || connection.privateKey.isEmpty())
        return true;

    const QString path = QDir(runtimeDir).filePath(
        QStringLiteral("key-") + QUuid::createUuid().toString(QUuid::WithoutBraces)
        + QStringLiteral(".tmp"));
    if (!writePrivateFile(path, connection.privateKey)) {
        *error = QStringLiteral("Impossibile creare il file temporaneo per la chiave \"%1\".")
                     .arg(connection.keyName);
        return false;
    }
    connection.keyPath = path;
    files->append(path);
    return true;
}

// One entry per host of the chain; see askpass.cpp for how a prompt is
// matched to an entry and answered.
QJsonObject askpassEntry(const Connection &connection)
{
    QJsonObject entry;
    entry[QStringLiteral("name")] = connection.displayName();
    entry[QStringLiteral("host")] = connection.host;
    entry[QStringLiteral("user")] = connection.user;
    entry[QStringLiteral("password")] = QString::fromUtf8(connection.password);
    entry[QStringLiteral("passphrase")] = QString::fromUtf8(connection.passphrase);
    // ssh names the key file in the passphrase prompt.
    if (connection.auth == AuthType::KeyFile && !connection.keyPath.isEmpty())
        entry[QStringLiteral("key")] = expandUserPath(connection.keyPath);
    switch (connection.otp) {
    case OtpMode::None:
        break;
    case OtpMode::Prompt:
        entry[QStringLiteral("otp")] = QStringLiteral("prompt");
        break;
    case OtpMode::Totp:
        entry[QStringLiteral("otp")] = QStringLiteral("totp");
        entry[QStringLiteral("totpSecret")] = QString::fromUtf8(connection.totpSecret);
        entry[QStringLiteral("totpDigits")] = connection.totpDigits;
        entry[QStringLiteral("totpPeriod")] = connection.totpPeriod;
        entry[QStringLiteral("totpAlgorithm")] = connection.totpAlgorithm;
        break;
    }
    return entry;
}

QJsonArray askpassEntries(const Connection &connection, const QVector<Connection> &jumpChain)
{
    QJsonArray entries;
    entries.append(askpassEntry(connection));
    for (const Connection &hop : jumpChain)
        entries.append(askpassEntry(hop));
    return entries;
}

bool validTargets(const Connection &connection, const QVector<Connection> &jumpChain,
                  QString *error)
{
    if (!safeHostToken(connection.host)) {
        *error = QStringLiteral("Host non valido: usa solo lettere, numeri, '.', '-', ':' o '[]'.");
        return false;
    }
    if (!safeHostToken(connection.user)) {
        *error = QStringLiteral("Utente non valido: usa solo lettere, numeri, '.', '_' o '-'.");
        return false;
    }
    for (const Connection &hop : jumpChain) {
        if (!safeHostToken(hop.host) || !safeHostToken(hop.user)) {
            *error = QStringLiteral("Jump host non valido: controlla host e utente di \"%1\".")
                         .arg(hop.displayName());
            return false;
        }
    }
    // Extra options are checked again here, not only in the dialog: they may
    // come from an imported archive.
    QStringList ignored;
    QString problem;
    if (!sshoptions::toArguments(connection.ssh.extra, &ignored, &problem)) {
        *error = QStringLiteral("%1: %2").arg(connection.displayName(), problem);
        return false;
    }
    for (const Connection &hop : jumpChain) {
        if (!sshoptions::toArguments(hop.ssh.extra, &ignored, &problem)) {
            *error = QStringLiteral("%1: %2").arg(hop.displayName(), problem);
            return false;
        }
    }
    return true;
}

enum class PlanMode { Session, Tunnels, Command, Sftp };

// Compression, agent and X11 forwarding where they make sense: X11 only in a
// terminal, the agent in a terminal or a remote command, compression always.
QStringList featureOptions(const Connection &connection, PlanMode mode)
{
    QStringList options;
    if (connection.ssh.compression)
        options << QStringLiteral("-C");
    if (connection.ssh.forwardAgent && (mode == PlanMode::Session || mode == PlanMode::Command))
        options << QStringLiteral("-o") << QStringLiteral("ForwardAgent=yes");
    if (mode == PlanMode::Session) {
        if (connection.ssh.x11 == SshOptions::X11::Untrusted)
            options << QStringLiteral("-X");
        else if (connection.ssh.x11 == SshOptions::X11::Trusted)
            options << QStringLiteral("-Y");
    }
    return options;
}

// Materializes embedded keys and the askpass document: terminal sessions and
// file transfers authenticate exactly the same way.
bool preparePrivateFiles(Connection &effective, QVector<Connection> &hops,
                         const QString &runtimeDir, QStringList *files, QString *askpassPath,
                         QString *error)
{
    for (Connection &hop : hops) {
        if (!materializeKey(hop, runtimeDir, files, error))
            return false;
    }
    if (!materializeKey(effective, runtimeDir, files, error))
        return false;

    QJsonObject askpassConfig;
    askpassConfig[QStringLiteral("entries")] = askpassEntries(effective, hops);

    QByteArray askpassContents = QJsonDocument(askpassConfig).toJson(QJsonDocument::Compact);
    const QString path = QDir(runtimeDir).filePath(
        QStringLiteral("askpass-") + QUuid::createUuid().toString(QUuid::WithoutBraces)
        + QStringLiteral(".json"));
    const bool written = writePrivateFile(path, askpassContents);
    crypto::cleanse(askpassContents);
    if (!written) {
        *error = QStringLiteral("Impossibile creare il file temporaneo delle credenziali in %1.")
                     .arg(runtimeDir);
        return false;
    }
    *askpassPath = path;
    files->append(path);
    // Written by the helper (attempt counters, no secrets), removed with the rest.
    files->append(path + QStringLiteral(".state"));
    return true;
}

QString proxyOption(const QString &ssh, const QVector<Connection> &hops)
{
    QString proxy;
    for (int i = hops.size() - 1; i >= 0; --i)
        proxy = hopCommand(ssh, hops.at(i), proxy);
    return proxy;
}

QStringList askpassEnvironment(const QString &askpassFile)
{
    QStringList environment;
#ifdef _WIN32
    // The askpass helper may show the host key dialog: let it come to the
    // foreground instead of only flashing in the taskbar. Called right after
    // a user action, while this process owns the foreground.
    AllowSetForegroundWindow(ASFW_ANY);
    // OpenSSH for Windows honours SSH_ASKPASS(_REQUIRE) and needs no DISPLAY.
    environment << QStringLiteral("SSH_ASKPASS=")
                       + QDir::toNativeSeparators(QCoreApplication::applicationFilePath())
                << QStringLiteral("SSH_ASKPASS_REQUIRE=force")
                << QStringLiteral("SSHMANAGER_ASKPASS_FILE=") + QDir::toNativeSeparators(askpassFile);
#else
    environment << QStringLiteral("SSH_ASKPASS=") + QCoreApplication::applicationFilePath()
                << QStringLiteral("SSH_ASKPASS_REQUIRE=force")
                << QStringLiteral("SSHMANAGER_ASKPASS_FILE=") + askpassFile;
    if (qEnvironmentVariableIsEmpty("DISPLAY"))
        environment << QStringLiteral("DISPLAY=:0");
#endif
    return environment;
}

} // namespace

QString expandUserPath(const QString &path)
{
    const QString trimmed = path.trimmed();
    if (trimmed == QLatin1String("~"))
        return QDir::homePath();
    if (trimmed.startsWith(QLatin1String("~/")))
        return QDir::homePath() + trimmed.mid(1);
#ifdef _WIN32
    if (trimmed.startsWith(QLatin1String("~\\")))
        return QDir::homePath() + QLatin1Char('/') + trimmed.mid(2);
#endif
    return trimmed;
}

bool parseQuickTarget(const QString &text, QString *user, QString *host, quint16 *port,
                      QString *normalized)
{
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty() || trimmed.contains(QRegularExpression(QStringLiteral("\\s"))))
        return false;

    QString userPart = qEnvironmentVariable("USER", qEnvironmentVariable("USERNAME"));
    if (userPart.isEmpty())
        userPart = QStringLiteral("root");

    QString rest = trimmed;
    bool explicitUser = false;
    const int at = rest.lastIndexOf(QLatin1Char('@'));
    if (at >= 0) {
        explicitUser = true;
        userPart = rest.left(at);
        rest = rest.mid(at + 1);
    }
    if (rest.isEmpty() || userPart.isEmpty())
        return false;

    QString hostPart = rest;
    quint16 parsedPort = 22;
    if (rest.startsWith(QLatin1Char('['))) {
        const int close = rest.indexOf(QLatin1Char(']'));
        if (close < 0)
            return false;
        hostPart = rest.mid(1, close - 1);
        const QString tail = rest.mid(close + 1);
        if (!tail.isEmpty()
            && (!tail.startsWith(QLatin1Char(':')) || !parsePort(tail.mid(1), &parsedPort)))
            return false;
    } else {
        const int firstColon = rest.indexOf(QLatin1Char(':'));
        const int lastColon = rest.lastIndexOf(QLatin1Char(':'));
        // Exactly one colon is host:port; several colons are a bare IPv6 host.
        if (firstColon >= 0 && firstColon == lastColon) {
            if (!parsePort(rest.mid(firstColon + 1), &parsedPort))
                return false;
            hostPart = rest.left(firstColon);
        }
    }

    if (hostPart.isEmpty() || !safeHostToken(userPart) || !safeHostToken(hostPart))
        return false;
    if (!explicitUser && !hostPart.contains(QLatin1Char('.'))
        && !hostPart.contains(QLatin1Char(':')) && hostPart != QLatin1String("localhost"))
        return false;

    if (user)
        *user = userPart;
    if (host)
        *host = hostPart;
    if (port)
        *port = parsedPort;
    if (normalized) {
        const QString shownHost = hostPart.contains(QLatin1Char(':'))
                                      ? QLatin1Char('[') + hostPart + QLatin1Char(']')
                                      : hostPart;
        QString value = userPart + QLatin1Char('@') + shownHost;
        if (parsedPort != 22)
            value += QLatin1Char(':') + QString::number(parsedPort);
        *normalized = value;
    }
    return true;
}

SshPlan buildQuickSshPlan(const QString &user, const QString &host, quint16 port)
{
    SshPlan plan;
    if (!safeHostToken(user) || !safeHostToken(host)) {
        plan.error = QStringLiteral("Destinazione non valida: controlla utente e host.");
        return plan;
    }
    if (port == 0) {
        plan.error = QStringLiteral("Porta non valida: usa un valore tra 1 e 65535.");
        return plan;
    }

    plan.program = sshExecutable();
    // No askpass file here and no PreferredAuthentications restriction: ssh can
    // use the agent, a key, or ask for a password directly in the terminal.
    plan.args << QStringLiteral("-o")
              << QStringLiteral("UserKnownHostsFile=") + optionPath(paths::knownHostsFile())
              // No askpass here: ssh asks to confirm a new host key in the terminal.
              << QStringLiteral("-o") << QStringLiteral("StrictHostKeyChecking=ask")
              << QStringLiteral("-o") << QStringLiteral("ConnectTimeout=20")
              << QStringLiteral("-o") << QStringLiteral("ServerAliveInterval=30")
              << QStringLiteral("-o") << QStringLiteral("ServerAliveCountMax=3")
              << QStringLiteral("-p") << QString::number(port)
              << user + QLatin1Char('@') + host;
    plan.environment << QStringLiteral("TERM=xterm-256color");
    plan.valid = true;
    return plan;
}

static SshPlan buildPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                         const QString &runtimeDir, PlanMode mode)
{
    SshPlan plan;
    const QString ssh = sshExecutable();
    const bool tunnelsOnly = mode == PlanMode::Tunnels;

    if (!validTargets(connection, jumpChain, &plan.error))
        return plan;

    // Validate the tunnels before any credential touches the disk. A remote
    // command runs without them: it must not fight a session over the ports.
    QStringList tunnelArgs;
    for (const TunnelConfig &tunnel : connection.tunnels) {
        if (mode != PlanMode::Command && tunnel.enabled
            && !appendTunnel(tunnel, connection.displayName(), &tunnelArgs, &plan.error))
            return plan;
    }
    if (tunnelsOnly && tunnelArgs.isEmpty()) {
        plan.error = QStringLiteral("\"%1\" non ha tunnel attivi da avviare.")
                         .arg(connection.displayName());
        return plan;
    }

    Connection effective = connection;
    QVector<Connection> hops = jumpChain;

    QString askpassFile;
    if (!preparePrivateFiles(effective, hops, runtimeDir, &plan.temporaryFiles, &askpassFile,
                             &plan.error))
        return plan;

    plan.program = ssh;
    plan.args = commonOptions(effective);
    plan.args << authOptions(effective);
    plan.args << featureOptions(effective, mode);
    if (tunnelsOnly) {
        // No remote command and no terminal; exit (and get restarted) when a
        // forward cannot be set up instead of running half-broken.
        plan.args << QStringLiteral("-N") << QStringLiteral("-T")
                  << QStringLiteral("-o") << QStringLiteral("ExitOnForwardFailure=yes");
    } else if (mode == PlanMode::Command) {
        // No terminal: plain stdout/stderr and the remote exit status.
        plan.args << QStringLiteral("-T");
    }
    plan.args << tunnelArgs;

    if (!hops.isEmpty())
        plan.args << QStringLiteral("-o") << QStringLiteral("ProxyCommand=") + proxyOption(ssh, hops);

    // Startup command: run it, then hand over to the user's login shell, so
    // the session stays interactive even if the command fails or exits.
    const QString startup = mode != PlanMode::Session
                                ? QString()
                                : snippets::expandBuiltins(effective.startupCommand.trimmed(),
                                                           effective);
    const bool inTmux = mode == PlanMode::Session && !effective.tmuxSession.isEmpty();
    const bool follow = mode == PlanMode::Session && effective.followDirectory;
    if (!startup.isEmpty() || inTmux || follow)
        plan.args << QStringLiteral("-t");

    plan.args << QStringLiteral("-p") << QString::number(effective.port);
    plan.args << effective.user + QLatin1Char('@') + effective.host;
    if (inTmux)
        plan.args << tmux::remoteCommand(effective.tmuxSession, startup, follow);
    else if (follow)
        plan.args << osc7::remoteCommand(startup);
    else if (!startup.isEmpty())
        plan.args << startup + QStringLiteral("; exec \"${SHELL:-/bin/sh}\" -l");

    plan.askpassFile = askpassFile;
    if (mode == PlanMode::Session)
        plan.environment << QStringLiteral("TERM=xterm-256color");
    plan.environment << askpassEnvironment(askpassFile);
#ifdef _WIN32
    // No DISPLAY on Windows: point ssh at the local X server (VcXsrv, X410...).
    if (mode == PlanMode::Session && effective.ssh.x11 != SshOptions::X11::Off)
        plan.environment << QStringLiteral("DISPLAY=") + sshoptions::x11Display();
#endif

    plan.valid = true;
    return plan;
}

SshPlan buildSshPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                     const QString &runtimeDir)
{
    return buildPlan(connection, jumpChain, runtimeDir, PlanMode::Session);
}

SshPlan buildTunnelPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                        const QString &runtimeDir)
{
    return buildPlan(connection, jumpChain, runtimeDir, PlanMode::Tunnels);
}

SshPlan buildCommandPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                         const QString &runtimeDir)
{
    return buildPlan(connection, jumpChain, runtimeDir, PlanMode::Command);
}

SftpPlan buildSftpPlan(const Connection &connection, const QVector<Connection> &jumpChain,
                       const QString &runtimeDir)
{
    SftpPlan plan;
    const QString ssh = sshExecutable();

    if (!validTargets(connection, jumpChain, &plan.error))
        return plan;

    Connection effective = connection;
    QVector<Connection> hops = jumpChain;

    QString askpassFile;
    if (!preparePrivateFiles(effective, hops, runtimeDir, &plan.temporaryFiles, &askpassFile,
                             &plan.error))
        return plan;

    // No tunnels here: the transfer only needs the SFTP subsystem.
    plan.program = ssh;
    plan.args = commonOptions(effective);
    plan.args << authOptions(effective);
    plan.args << featureOptions(effective, PlanMode::Sftp);
    if (!hops.isEmpty())
        plan.args << QStringLiteral("-o") << QStringLiteral("ProxyCommand=") + proxyOption(ssh, hops);
    plan.args << QStringLiteral("-p") << QString::number(effective.port);
    plan.args << QStringLiteral("-s");
    plan.args << effective.user + QLatin1Char('@') + effective.host;
    plan.args << QStringLiteral("sftp");

    plan.environment = askpassEnvironment(askpassFile);
    plan.valid = true;
    return plan;
}

namespace sshoptions {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("sshoptions", text);
}

} // namespace

bool validate(const QString &option, QString *normalized, QString *error)
{
    static const QRegularExpression form(
        QStringLiteral("^\\s*([A-Za-z][A-Za-z0-9]*)\\s*(?:=\\s*|\\s+)(\\S.*?)\\s*$"));
    // Run a program or load a library on this computer.
    static const QStringList dangerous = {
        QStringLiteral("proxycommand"),       QStringLiteral("localcommand"),
        QStringLiteral("permitlocalcommand"), QStringLiteral("knownhostscommand"),
        QStringLiteral("pkcs11provider"),     QStringLiteral("securitykeyprovider"),
        QStringLiteral("match"),              QStringLiteral("include"),
    };
    // Set by SSH Manager from the connection.
    static const QStringList managed = {
        QStringLiteral("host"),                  QStringLiteral("hostname"),
        QStringLiteral("user"),                  QStringLiteral("port"),
        QStringLiteral("proxyjump"),             QStringLiteral("stricthostkeychecking"),
        QStringLiteral("userknownhostsfile"),    QStringLiteral("globalknownhostsfile"),
        QStringLiteral("remotecommand"),
    };

    const QRegularExpressionMatch match = form.match(option);
    const bool controlCharacters =
        option.contains(QRegularExpression(QStringLiteral("[\\x00-\\x1f\\x7f]")));
    if (!match.hasMatch() || controlCharacters) {
        if (error)
            *error = tr("Opzione non valida «%1»: scrivi Chiave=valore").arg(option.trimmed());
        return false;
    }
    const QString key = match.captured(1);
    const QString lower = key.toLower();
    if (dangerous.contains(lower)) {
        if (error)
            *error = tr("Opzione «%1» non consentita: esegue programmi o carica librerie su "
                        "questo computer")
                         .arg(key);
        return false;
    }
    if (managed.contains(lower)) {
        if (error)
            *error = tr("Opzione «%1» non consentita: è impostata da SSH Manager dai dati della "
                        "connessione")
                         .arg(key);
        return false;
    }
    if (normalized)
        *normalized = key + QLatin1Char('=') + match.captured(2);
    return true;
}

bool toArguments(const QStringList &options, QStringList *arguments, QString *error)
{
    QStringList out;
    for (const QString &option : options) {
        if (option.trimmed().isEmpty())
            continue;
        QString normalized;
        if (!validate(option, &normalized, error))
            return false;
        out << QStringLiteral("-o") << normalized;
    }
    *arguments = out;
    return true;
}

QString x11Display()
{
    const QString stored = QSettings().value(QStringLiteral("ssh/x11Display")).toString().trimmed();
    return stored.isEmpty() ? QStringLiteral("localhost:0.0") : stored;
}

} // namespace sshoptions

namespace tmux {

namespace {

// POSIX single quoting for the remote sh.
QString quote(const QString &text)
{
    QString escaped = text;
    escaped.replace(QLatin1Char('\''), QLatin1String("'\\''"));
    return QLatin1Char('\'') + escaped + QLatin1Char('\'');
}

} // namespace

QString baseName(const QString &connectionName)
{
    QString name = connectionName.toLower();
    name.replace(QRegularExpression(QStringLiteral("[^a-z0-9_-]+")), QStringLiteral("-"));
    name.remove(QRegularExpression(QStringLiteral("^-+|-+$")));
    if (name.isEmpty())
        name = QStringLiteral("session");
    return QStringLiteral("sshm-") + name.left(40);
}

QString remoteCommand(const QString &session, const QString &startup, bool followDirectory)
{
    const QString shell = QStringLiteral("exec \"${SHELL:-/bin/sh}\" -l");
    const QString notice = QCoreApplication::translate(
        "tmux", "SSH Manager: tmux non è installato su questo server, si apre una shell normale "
                "(la sessione non sopravvive alle disconnessioni).");
    // The shell of the first window: startup command, folder reports.
    const QString first = followDirectory ? osc7::shellScript(startup)
                          : startup.isEmpty() ? QString()
                                              : startup + QStringLiteral("; ") + shell;
    QString script = QStringLiteral("if command -v tmux >/dev/null 2>&1; then exec tmux new-session -A -s ")
                     + quote(session);
    // Only when the session is created: tmux ignores the command on attach.
    if (!first.isEmpty())
        script += QLatin1Char(' ') + quote(first);
    // Windows opened later inside tmux report their folder too: they start
    // through the same script (an exported PROMPT_COMMAND alone would be
    // dropped by a .bashrc that assigns it).
    if (followDirectory) {
        script += QStringLiteral(" \\; set-option default-command ")
                  + quote(osc7::remoteCommand(QString()));
    }
    script += QStringLiteral("; else printf '%s\\n' ") + quote(notice) + QStringLiteral("; ");
    if (followDirectory)
        script += osc7::shellScript(startup);
    else
        script += (startup.isEmpty() ? QString() : startup + QStringLiteral("; ")) + shell;
    script += QStringLiteral("; fi");
    return QStringLiteral("exec sh -c ") + quote(script);
}

QString killCommand(const QString &session)
{
    return QStringLiteral("tmux kill-session -t ") + quote(session);
}

} // namespace tmux

namespace osc7 {

QString promptCommand()
{
    // Inside tmux the sequence goes through tmux's passthrough (DCS tmux;
    // with ESC doubled), which each shell turns on once for its own pane
    // (tmux 3.3+; older versions just do not follow).
    return QStringLiteral(
        R"(__sshm_p=${PWD//%/%25}; __sshm_p=${__sshm_p//\#/%23}; __sshm_p=${__sshm_p//\?/%3F}; )"
        R"(if [ -n "$TMUX" ]; then )"
        R"([ -n "$__sshm_t" ] || { tmux set-option -p allow-passthrough on >/dev/null 2>&1; __sshm_t=1; }; )"
        R"(printf '\033Ptmux;\033\033]7;file://%s%s\007\033\\' "${HOSTNAME:-}" "$__sshm_p"; )"
        R"(else printf '\033]7;file://%s%s\007' "${HOSTNAME:-}" "$__sshm_p"; fi)");
}

namespace {

// rc file of an interactive bash started with --rcfile: the startup files of
// a login shell, then the folder report on top of whatever PROMPT_COMMAND
// they left (a .bashrc that assigns it would otherwise drop the report).
// The exported PROMPT_COMMAND (ours) is kept for nested shells.
QString bashRcFile()
{
    return QStringLiteral(
        "command rm -f -- \"$__SSHM_RC\"; unset __SSHM_RC\n"
        "__sshm_pc=$PROMPT_COMMAND\n"
        "[ -r /etc/profile ] && . /etc/profile\n"
        "if [ -r ~/.bash_profile ]; then . ~/.bash_profile\n"
        "elif [ -r ~/.bash_login ]; then . ~/.bash_login\n"
        "elif [ -r ~/.profile ]; then . ~/.profile; fi\n"
        "case \";$PROMPT_COMMAND;\" in *\"$__sshm_pc\"*) ;;\n"
        "*) PROMPT_COMMAND=\"$__sshm_pc${PROMPT_COMMAND:+; $PROMPT_COMMAND}\"; export -n PROMPT_COMMAND ;; esac\n"
        "unset __sshm_pc\n"
        // Not a login shell for bash: keep "logout" working.
        "logout() { builtin exit \"$@\"; }\n");
}

// zsh: a temporary ZDOTDIR whose files source the user's ones (from the
// user's ZDOTDIR, which .zshenv may change), then add the report as a precmd
// hook and give ZDOTDIR back; .zlogin and later are read from the user's.
QString zshFile(const QString &name)
{
    QString file = QStringLiteral(
                       "__sshm_d=$ZDOTDIR; ZDOTDIR=$__sshm_u\n"
                       "[[ -r \"$ZDOTDIR/%1\" ]] && builtin source \"$ZDOTDIR/%1\"\n"
                       "__sshm_u=$ZDOTDIR\n")
                       .arg(name);
    if (name == QLatin1String(".zshenv"))
        file.prepend(QStringLiteral("__sshm_u=${__SSHM_ZDOTDIR:-$HOME}\n"));
    if (name != QLatin1String(".zshrc"))
        return file + QStringLiteral("ZDOTDIR=$__sshm_d\n");
    return file
           + QStringLiteral(
               "if [[ -z $__SSHM_ZDOTDIR && $ZDOTDIR == $HOME ]]; then unset ZDOTDIR; fi\n"
               "command rm -rf -- \"$__sshm_d\"; unset __sshm_d __sshm_u __SSHM_ZDOTDIR\n"
               "__sshm_osc7() {\n"
               "  local p=${PWD//\\%/%25}; p=${p//\\#/%23}; p=${p//\\?/%3F}\n"
               "  if [[ -n $TMUX ]]; then\n"
               "    [[ -n $__sshm_t ]] || { tmux set-option -p allow-passthrough on >/dev/null 2>&1; __sshm_t=1; }\n"
               "    printf '\\033Ptmux;\\033\\033]7;file://%s%s\\007\\033\\\\' \"$HOST\" \"$p\"\n"
               "  else printf '\\033]7;file://%s%s\\007' \"$HOST\" \"$p\"; fi\n"
               "}\n"
               "precmd_functions+=(__sshm_osc7)\n");
}

} // namespace

QString shellScript(const QString &startup)
{
    QString script = QStringLiteral("PROMPT_COMMAND=") + tmux::quote(promptCommand())
                     + QStringLiteral("; export PROMPT_COMMAND; ");
    if (!startup.isEmpty())
        script += startup + QStringLiteral("; ");
    // bash and zsh: report from after the user's startup files. Anything
    // else (or no mktemp): the login shell with the exported PROMPT_COMMAND.
    const QString temp = QStringLiteral("\"${TMPDIR:-/tmp}/sshm.XXXXXXXX\"");
    script += QStringLiteral("__sshm_s=${SHELL:-/bin/sh}; case ${__sshm_s##*/} in "
                             "bash) if __SSHM_RC=$(mktemp ")
              + temp + QStringLiteral(" 2>/dev/null) && printf '%s' ") + tmux::quote(bashRcFile())
              + QStringLiteral(" >\"$__SSHM_RC\"; then export __SSHM_RC; "
                               "exec \"$__sshm_s\" --rcfile \"$__SSHM_RC\" -i; fi;; "
                               "zsh) if __sshm_d=$(mktemp -d ")
              + temp + QStringLiteral(" 2>/dev/null)");
    for (const QString &name : {QStringLiteral(".zshenv"), QStringLiteral(".zprofile"),
                                QStringLiteral(".zshrc")}) {
        script += QStringLiteral(" && printf '%s' ") + tmux::quote(zshFile(name))
                  + QStringLiteral(" >\"$__sshm_d/") + name + QLatin1Char('"');
    }
    script += QStringLiteral("; then __SSHM_ZDOTDIR=${ZDOTDIR-}; export __SSHM_ZDOTDIR; "
                             "ZDOTDIR=$__sshm_d; export ZDOTDIR; exec \"$__sshm_s\" -l; fi;; esac; ");
    return script + QStringLiteral("exec \"${SHELL:-/bin/sh}\" -l");
}

QString remoteCommand(const QString &startup)
{
    return QStringLiteral("exec sh -c ") + tmux::quote(shellScript(startup));
}

bool parse(const QUrl &url, QString *host, QString *path)
{
    if (!url.isValid() || url.scheme().compare(QLatin1String("file"), Qt::CaseInsensitive) != 0)
        return false;
    const QString decoded = url.path(QUrl::FullyDecoded);
    if (!decoded.startsWith(QLatin1Char('/')))
        return false;
    *host = url.host().toLower();
    *path = decoded;
    return true;
}

} // namespace osc7