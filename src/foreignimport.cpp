#include "foreignimport.h"

#include <QCoreApplication>
#include <QFileInfo>
#include <QMap>
#include <QRegularExpression>
#include <QSet>
#include <QStringDecoder>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace foreignimport {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("foreignimport", text);
}

QString localUser()
{
    QString user = qEnvironmentVariable("USER", qEnvironmentVariable("USERNAME"));
    return user.isEmpty() ? QStringLiteral("root") : user;
}

QString findExisting(const ConnectionStore &store, const QString &host, const QString &user,
                     quint16 port)
{
    QVector<const Connection *> connections;
    store.collectConnections(connections);
    for (const Connection *connection : connections) {
        if (connection->host.compare(host, Qt::CaseInsensitive) == 0 && connection->user == user
            && connection->port == port)
            return connection->id;
    }
    return QString();
}

// "host:port", "[v6]:port" or a bare port.
bool splitEndpoint(const QString &text, QString *host, quint16 *port)
{
    QString h;
    QString p = text;
    const int colon = text.lastIndexOf(QLatin1Char(':'));
    if (colon >= 0) {
        h = text.left(colon);
        p = text.mid(colon + 1);
        if (h.startsWith(QLatin1Char('[')) && h.endsWith(QLatin1Char(']')))
            h = h.mid(1, h.size() - 2);
    }
    bool ok = false;
    const uint value = p.toUInt(&ok);
    if (!ok || value == 0 || value > 65535)
        return false;
    *host = h;
    *port = quint16(value);
    return true;
}

// PortForwardings: "L8080=localhost:80,R2222=localhost:22,D1080", each entry
// optionally prefixed by 4 or 6 (address family) and with a bind address
// ("L127.0.0.1:8080=...").
QVector<TunnelConfig> parseForwardings(const QString &text, QStringList *unparsed)
{
    QVector<TunnelConfig> tunnels;
    for (QString entry : text.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
        entry = entry.trimmed();
        if (entry.startsWith(QLatin1Char('4')) || entry.startsWith(QLatin1Char('6')))
            entry.remove(0, 1);
        if (entry.isEmpty())
            continue;
        const QChar kind = entry.at(0).toUpper();
        const QString rest = entry.mid(1);
        const int equals = rest.indexOf(QLatin1Char('='));
        QString source = equals >= 0 ? rest.left(equals) : rest;
        const QString destination = equals >= 0 ? rest.mid(equals + 1) : QString();

        TunnelConfig tunnel;
        QString bind;
        quint16 sourcePort = 0;
        if (!splitEndpoint(source, &bind, &sourcePort)) {
            unparsed->append(entry);
            continue;
        }
        if (kind == QLatin1Char('D')) {
            tunnel.type = TunnelType::Dynamic;
            tunnel.localAddress = bind.isEmpty() ? QStringLiteral("127.0.0.1") : bind;
            tunnel.localPort = sourcePort;
            tunnels.append(tunnel);
            continue;
        }
        QString destHost;
        quint16 destPort = 0;
        if (!splitEndpoint(destination, &destHost, &destPort) || destHost.isEmpty()) {
            unparsed->append(entry);
            continue;
        }
        if (kind == QLatin1Char('L')) {
            tunnel.type = TunnelType::Local;
            tunnel.localAddress = bind.isEmpty() ? QStringLiteral("127.0.0.1") : bind;
            tunnel.localPort = sourcePort;
            tunnel.remoteHost = destHost;
            tunnel.remotePort = destPort;
        } else if (kind == QLatin1Char('R')) {
            // Listen on the server at [bind:]sourcePort, connect to the
            // destination from this computer.
            tunnel.type = TunnelType::Remote;
            tunnel.remoteHost = bind;
            tunnel.remotePort = sourcePort;
            tunnel.localAddress = destHost;
            tunnel.localPort = destPort;
        } else {
            unparsed->append(entry);
            continue;
        }
        tunnels.append(tunnel);
    }
    return tunnels;
}

// Quoted .reg string: backslash escapes \\ and \".
QString unquoteRegString(const QString &text, int *end)
{
    QString out;
    int i = 1; // after the opening quote
    while (i < text.size()) {
        const QChar c = text.at(i);
        if (c == QLatin1Char('\\') && i + 1 < text.size()) {
            out.append(text.at(i + 1));
            i += 2;
            continue;
        }
        if (c == QLatin1Char('"'))
            break;
        out.append(c);
        ++i;
    }
    *end = i + 1;
    return out;
}

} // namespace

QString unescapePuttyName(const QString &key)
{
    QByteArray out;
    const QByteArray utf8 = key.toUtf8();
    for (int i = 0; i < utf8.size(); ++i) {
        if (utf8.at(i) == '%' && i + 2 < utf8.size()) {
            bool ok = false;
            const int value = utf8.mid(i + 1, 2).toInt(&ok, 16);
            if (ok) {
                out.append(char(value));
                i += 2;
                continue;
            }
        }
        out.append(utf8.at(i));
    }
    return QString::fromUtf8(out);
}

#ifdef _WIN32
QVector<PuttySession> readPuttyRegistry(QString *error)
{
    QVector<PuttySession> sessions;
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\SimonTatham\\PuTTY\\Sessions", 0,
                      KEY_READ, &root) != ERROR_SUCCESS) {
        if (error)
            *error = tr("Nessuna sessione PuTTY salvata per questo utente.");
        return sessions;
    }
    for (DWORD index = 0;; ++index) {
        wchar_t keyName[512];
        DWORD keyLength = 512;
        if (RegEnumKeyExW(root, index, keyName, &keyLength, nullptr, nullptr, nullptr, nullptr)
            != ERROR_SUCCESS)
            break;
        HKEY sessionKey = nullptr;
        if (RegOpenKeyExW(root, keyName, 0, KEY_READ, &sessionKey) != ERROR_SUCCESS)
            continue;
        PuttySession session;
        session.name = unescapePuttyName(QString::fromWCharArray(keyName, int(keyLength)));
        for (DWORD v = 0;; ++v) {
            wchar_t valueName[256];
            DWORD nameLength = 256;
            DWORD type = 0;
            BYTE data[8192];
            DWORD dataLength = sizeof(data);
            const LONG result = RegEnumValueW(sessionKey, v, valueName, &nameLength, nullptr,
                                              &type, data, &dataLength);
            if (result == ERROR_NO_MORE_ITEMS)
                break;
            if (result != ERROR_SUCCESS)
                continue; // value too large: not one we read
            const QString name = QString::fromWCharArray(valueName, int(nameLength));
            if (type == REG_DWORD && dataLength == 4) {
                session.values.insert(name, int(*reinterpret_cast<DWORD *>(data)));
            } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
                QString text = QString::fromWCharArray(reinterpret_cast<const wchar_t *>(data),
                                                       int(dataLength / sizeof(wchar_t)));
                while (text.endsWith(QChar(0)))
                    text.chop(1);
                session.values.insert(name, text);
            }
        }
        RegCloseKey(sessionKey);
        sessions.append(session);
    }
    RegCloseKey(root);
    return sessions;
}
#endif

QVector<PuttySession> parsePuttyRegFile(const QByteArray &data, QString *error)
{
    QString text;
    if (data.startsWith("\xFF\xFE")) {
        text = QStringDecoder(QStringDecoder::Utf16LE).decode(data.mid(2));
    } else if (data.startsWith("\xFE\xFF")) {
        text = QStringDecoder(QStringDecoder::Utf16BE).decode(data.mid(2));
    } else {
        QStringDecoder utf8(QStringDecoder::Utf8);
        text = utf8.decode(data);
        if (utf8.hasError()) // REGEDIT4 files are in the ANSI code page
            text = QString::fromLocal8Bit(data);
    }
    text.replace(QLatin1String("\r\n"), QLatin1String("\n"));
    // Hex values continue on the next line after a trailing backslash.
    text.replace(QRegularExpression(QStringLiteral("\\\\\\n\\s*")), QString());

    static const QRegularExpression section(
        QStringLiteral("^\\[(-?)HKEY_[A-Z_]+\\\\Software\\\\SimonTatham\\\\PuTTY\\\\Sessions\\\\([^\\]\\\\]+)\\]\\s*$"),
        QRegularExpression::CaseInsensitiveOption);

    QVector<PuttySession> sessions;
    PuttySession *current = nullptr;
    for (const QString &rawLine : text.split(QLatin1Char('\n'))) {
        const QString line = rawLine.trimmed();
        if (line.startsWith(QLatin1Char('['))) {
            current = nullptr;
            const QRegularExpressionMatch match = section.match(line);
            if (match.hasMatch() && match.captured(1).isEmpty()) {
                PuttySession session;
                session.name = unescapePuttyName(match.captured(2));
                sessions.append(session);
                current = &sessions.last();
            }
            continue;
        }
        if (!current || !line.startsWith(QLatin1Char('"')))
            continue;
        int end = 0;
        const QString name = unquoteRegString(line, &end);
        if (end >= line.size() || line.at(end) != QLatin1Char('='))
            continue;
        const QString value = line.mid(end + 1);
        if (value.startsWith(QLatin1Char('"'))) {
            int valueEnd = 0;
            current->values.insert(name, unquoteRegString(value, &valueEnd));
        } else if (value.startsWith(QLatin1String("dword:"), Qt::CaseInsensitive)) {
            bool ok = false;
            const uint number = value.mid(6).toUInt(&ok, 16);
            if (ok)
                current->values.insert(name, int(number));
        }
    }
    if (sessions.isEmpty() && error)
        *error = tr("Il file non contiene sessioni PuTTY (chiave "
                    "HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions).");
    return sessions;
}

ConnectionStore fromPutty(const QVector<PuttySession> &sessions, const ConnectionStore &current,
                          QStringList *warnings)
{
    ConnectionStore store;
    QSet<QString> usedIds;
    const auto makeId = [&](const QString &host, const QString &user, quint16 port) {
        QString id = findExisting(current, host, user, port);
        if (id.isEmpty() || usedIds.contains(id))
            id = ConnectionStore::newId();
        usedIds.insert(id);
        return id;
    };

    QMap<QString, QStringList> otherProtocols; // protocol -> session names
    QStringList ppkKeys, noHost, noUser, x11, agentForwarding, compression, otherProxy,
        badForwardings;
    QHash<QString, QString> idBySessionName;
    struct PendingJump {
        QString connectionId;
        QString sessionName;
        QString proxyHost;
        quint16 proxyPort;
        QString proxyUser;
    };
    QVector<PendingJump> jumps;

    for (const PuttySession &session : sessions) {
        if (session.name == QLatin1String("Default Settings"))
            continue;
        const auto value = [&](const char *key) {
            return session.values.value(QString::fromLatin1(key));
        };
        const QString protocol = value("Protocol").toString().isEmpty()
                                     ? QStringLiteral("ssh")
                                     : value("Protocol").toString().toLower();
        if (protocol != QLatin1String("ssh")) {
            otherProtocols[protocol] << session.name;
            continue;
        }

        Connection connection;
        connection.name = session.name;
        QString host = value("HostName").toString().trimmed();
        QString user = value("UserName").toString().trimmed();
        const int at = host.lastIndexOf(QLatin1Char('@'));
        if (at >= 0) {
            if (user.isEmpty())
                user = host.left(at);
            host = host.mid(at + 1);
        }
        if (host.isEmpty()) {
            noHost << session.name;
            continue;
        }
        if (user.isEmpty()) {
            user = localUser();
            noUser << session.name;
        }
        connection.host = host;
        connection.user = user;
        const int port = value("PortNumber").toInt();
        connection.port = port > 0 && port <= 65535 ? quint16(port) : 22;

        const QString key = value("PublicKeyFile").toString().trimmed();
        if (!key.isEmpty()) {
            connection.auth = AuthType::KeyFile;
            connection.keyPath = key;
            if (key.endsWith(QLatin1String(".ppk"), Qt::CaseInsensitive))
                ppkKeys << session.name;
        } else {
            // PuTTY asks for the password or uses Pageant: the password is
            // asked at the first connection.
            connection.auth = AuthType::Password;
        }

        QStringList unparsed;
        connection.tunnels = parseForwardings(value("PortForwardings").toString(), &unparsed);
        if (!unparsed.isEmpty())
            badForwardings << QStringLiteral("%1 (%2)").arg(session.name, unparsed.join(QStringLiteral(", ")));

        const QString remoteCommand = value("RemoteCommand").toString().trimmed();
        if (!remoteCommand.isEmpty())
            connection.startupCommand = remoteCommand;

        if (value("X11Forward").toInt() != 0)
            x11 << session.name;
        if (value("AgentFwd").toInt() != 0)
            agentForwarding << session.name;
        if (value("Compression").toInt() != 0)
            compression << session.name;

        connection.id = makeId(connection.host, connection.user, connection.port);
        idBySessionName.insert(session.name, connection.id);

        // ProxyMethod 6: through another SSH server (PuTTY 0.77+), the host
        // may name a saved session. Other proxies have no equivalent.
        const int proxyMethod = value("ProxyMethod").toInt();
        const QString proxyHost = value("ProxyHost").toString().trimmed();
        if (proxyMethod == 6 && !proxyHost.isEmpty()) {
            const int proxyPort = value("ProxyPort").toInt();
            jumps.append({connection.id, session.name, proxyHost,
                          quint16(proxyPort > 0 && proxyPort <= 65535 ? proxyPort : 22),
                          value("ProxyUsername").toString().trimmed()});
        } else if (proxyMethod != 0 && !proxyHost.isEmpty()) {
            otherProxy << session.name;
        }

        Node node;
        node.kind = Node::Kind::Host;
        node.id = connection.id;
        node.name = connection.name;
        node.conn = connection;
        store.root.children.append(node);
    }

    // Jump hosts: a saved session, an imported host, or a new connection.
    for (const PendingJump &jump : std::as_const(jumps)) {
        QString jumpId = idBySessionName.value(jump.proxyHost);
        if (jumpId.isEmpty()) {
            QString user = jump.proxyUser;
            QString host = jump.proxyHost;
            const int at = host.lastIndexOf(QLatin1Char('@'));
            if (at >= 0) {
                if (user.isEmpty())
                    user = host.left(at);
                host = host.mid(at + 1);
            }
            if (user.isEmpty())
                user = localUser();
            QVector<const Connection *> imported;
            store.collectConnections(imported);
            for (const Connection *candidate : std::as_const(imported)) {
                if (candidate->host.compare(host, Qt::CaseInsensitive) == 0
                    && candidate->user == user && candidate->port == jump.proxyPort) {
                    jumpId = candidate->id;
                    break;
                }
            }
            if (jumpId.isEmpty()) {
                Node node;
                node.kind = Node::Kind::Host;
                node.name = node.conn.name = host;
                node.conn.host = host;
                node.conn.user = user;
                node.conn.port = jump.proxyPort;
                node.conn.auth = AuthType::Password;
                node.id = node.conn.id = makeId(host, user, jump.proxyPort);
                store.root.children.append(node);
                jumpId = node.id;
            }
        }
        if (Connection *connection = store.findConnection(jump.connectionId);
            connection && jumpId != connection->id)
            connection->jumpId = jumpId;
    }
    store.markReferencedJumpHosts();

    if (warnings) {
        const auto list = [](const QStringList &names) { return names.join(QStringLiteral(", ")); };
        for (auto it = otherProtocols.cbegin(); it != otherProtocols.cend(); ++it)
            warnings->append(tr("Protocollo %1 non supportato, sessioni non importate: %2")
                                 .arg(it.key(), list(it.value())));
        if (!noHost.isEmpty())
            warnings->append(tr("Senza host, non importate: %1").arg(list(noHost)));
        if (!noUser.isEmpty())
            warnings->append(tr("Utente non indicato, impostato a %1: %2")
                                 .arg(localUser(), list(noUser)));
        if (!ppkKeys.isEmpty())
            warnings->append(tr("Chiavi .ppk di PuTTY, che OpenSSH non legge: convertile con "
                                "PuTTYgen (Conversioni › Esporta chiave OpenSSH) e aggiorna la "
                                "connessione: %1")
                                 .arg(list(ppkKeys)));
        if (!x11.isEmpty())
            warnings->append(tr("X11 forwarding non ancora supportato: %1").arg(list(x11)));
        if (!agentForwarding.isEmpty())
            warnings->append(tr("Inoltro dell'agent non ancora supportato: %1").arg(list(agentForwarding)));
        if (!compression.isEmpty())
            warnings->append(tr("Compressione non ancora supportata: %1").arg(list(compression)));
        if (!otherProxy.isEmpty())
            warnings->append(tr("Proxy diverso da SSH non supportato: %1").arg(list(otherProxy)));
        if (!badForwardings.isEmpty())
            warnings->append(tr("Port forwarding non riconosciuti: %1").arg(list(badForwardings)));
    }
    return store;
}

} // namespace foreignimport
