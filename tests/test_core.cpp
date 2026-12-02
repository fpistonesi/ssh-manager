// Second factor, askpass helper and session log tests.
//
// The integration tests run the real executable in askpass mode, the way
// OpenSSH does; its path comes from SSHMANAGER_EXE (set by CMake).

#include "askpass.h"
#include "credaudit.h"
#include "foreignimport.h"
#include "highlight.h"
#include "localshells.h"
#include "monitor.h"
#include "sessionend.h"
#include "sessionlog.h"
#include "sessionrestore.h"
#include "sshcommand.h"
#include "totp.h"
#include "vault.h"
#include "vaultbackup.h"

#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QtTest>

class CoreTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void base32();
    void rfc6238_data();
    void rfc6238();
    void otpauthUri();
    void invalidSecrets();
    void classify_data();
    void classify();
    void helperAnswers_data();
    void helperAnswers();
    void logFilter_data();
    void logFilter();
    void puttyRegFile();
    void puttyUnescape();
    void puttyRegistrySmoke();
    void localShells();
    void sshOptionValidation_data();
    void sshOptionValidation();
    void sshOptionArguments();
    void sshOptionsAgainstServer();
    void logRules();
    void logRetention();
    void vaultBackups();
    void tmuxCommands();
    void followDirectory();
    void sessionEndNetwork_data();
    void sessionEndNetwork();
    void sessionRestoreRecord();
    void monitorSamples();
    void highlightRules();
    void credentialKeys();

private:
    QTemporaryDir settingsDir_;
    QString runHelper(const QString &askpassFile, const QString &prompt, int *exitCode = nullptr);
};

// Settings in an .ini file of a temporary folder: never the user's ones.
void CoreTest::initTestCase()
{
    QVERIFY(settingsDir_.isValid());
    QCoreApplication::setOrganizationName(QStringLiteral("sshmanager-test"));
    QCoreApplication::setApplicationName(QStringLiteral("sshmanager-test"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir_.path());
}

void CoreTest::base32()
{
    bool ok = false;
    QCOMPARE(totp::base32Decode(QStringLiteral("MZXW6YTBOI======"), &ok), QByteArray("foobar"));
    QVERIFY(ok);
    QCOMPARE(totp::base32Decode(QStringLiteral("mzxw 6ytb-oi"), &ok), QByteArray("foobar"));
    QVERIFY(ok);
    totp::base32Decode(QStringLiteral("MZXW1"), &ok); // '1' is not Base32
    QVERIFY(!ok);
}

// RFC 6238, appendix B (8 digits).
void CoreTest::rfc6238_data()
{
    QTest::addColumn<QString>("algorithm");
    QTest::addColumn<QByteArray>("key");
    QTest::addColumn<qint64>("time");
    QTest::addColumn<QString>("expected");

    const QByteArray sha1 = "12345678901234567890";
    const QByteArray sha256 = "12345678901234567890123456789012";
    const QByteArray sha512 = "1234567890123456789012345678901234567890123456789012345678901234";
    QTest::newRow("sha1-59") << "SHA1" << sha1 << qint64(59) << "94287082";
    QTest::newRow("sha256-59") << "SHA256" << sha256 << qint64(59) << "46119246";
    QTest::newRow("sha512-59") << "SHA512" << sha512 << qint64(59) << "90693936";
    QTest::newRow("sha1-1111111109") << "SHA1" << sha1 << qint64(1111111109) << "07081804";
    QTest::newRow("sha256-1234567890") << "SHA256" << sha256 << qint64(1234567890) << "91819424";
    QTest::newRow("sha512-20000000000") << "SHA512" << sha512 << qint64(20000000000) << "47863826";
}

QString toBase32(const QByteArray &data)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    QString out;
    quint32 buffer = 0;
    int bits = 0;
    for (const char c : data) {
        buffer = (buffer << 8) | quint8(c);
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.append(QLatin1Char(alphabet[(buffer >> bits) & 31]));
        }
    }
    if (bits > 0)
        out.append(QLatin1Char(alphabet[(buffer << (5 - bits)) & 31]));
    return out;
}

void CoreTest::rfc6238()
{
    QFETCH(QString, algorithm);
    QFETCH(QByteArray, key);
    QFETCH(qint64, time);
    QFETCH(QString, expected);

    totp::Settings settings;
    settings.secret = toBase32(key);
    settings.digits = 8;
    settings.algorithm = algorithm;
    QCOMPARE(totp::code(settings, time), expected);
}

void CoreTest::otpauthUri()
{
    totp::Settings settings;
    QVERIFY(totp::parse(QStringLiteral("otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP"
                                       "&issuer=ACME&digits=8&period=60&algorithm=SHA256"),
                        &settings));
    QCOMPARE(settings.secret, QStringLiteral("JBSWY3DPEHPK3PXP"));
    QCOMPARE(settings.digits, 8);
    QCOMPARE(settings.period, 60);
    QCOMPARE(settings.algorithm, QStringLiteral("SHA256"));

    // A bare secret keeps the other values.
    totp::Settings bare;
    QVERIFY(totp::parse(QStringLiteral("jbsw y3dp ehpk 3pxp"), &bare));
    QCOMPARE(bare.secret, QStringLiteral("JBSWY3DPEHPK3PXP"));
    QCOMPARE(bare.digits, 6);
    QCOMPARE(bare.period, 30);
}

void CoreTest::invalidSecrets()
{
    totp::Settings settings;
    QVERIFY(!totp::parse(QString(), &settings));
    QVERIFY(!totp::parse(QStringLiteral("not base32!"), &settings));
    QVERIFY(!totp::parse(QStringLiteral("otpauth://hotp/x?secret=JBSWY3DP"), &settings));
    QVERIFY(!totp::parse(QStringLiteral("otpauth://totp/x?secret=JBSWY3DP&digits=4"), &settings));
    settings.secret = QStringLiteral("JBSWY3DP");
    settings.algorithm = QStringLiteral("MD5");
    QVERIFY(totp::code(settings, 0).isEmpty());
}

void CoreTest::classify_data()
{
    using askpass::PromptKind;
    QTest::addColumn<QString>("prompt");
    QTest::addColumn<int>("kind");

    QTest::newRow("password") << "alice@web1's password: " << int(PromptKind::Password);
    QTest::newRow("kbd-password") << "(alice@web1) Password: " << int(PromptKind::Password);
    QTest::newRow("current-password") << "Current password: " << int(PromptKind::Password);
    QTest::newRow("passphrase") << "Enter passphrase for key '/run/key-1.tmp': "
                                << int(PromptKind::Passphrase);
    QTest::newRow("google-auth") << "(alice@web1) Verification code: " << int(PromptKind::Otp);
    QTest::newRow("oath") << "One-time password (OATH) for `alice': " << int(PromptKind::Otp);
    QTest::newRow("duo") << "Duo two-factor login for alice\n\nPasscode or option (1-3): "
                         << int(PromptKind::Otp);
    QTest::newRow("token") << "Enter your token code: " << int(PromptKind::Otp);
    QTest::newRow("new-password") << "New password: " << int(PromptKind::Other);
    QTest::newRow("retype") << "Retype new password: " << int(PromptKind::Other);
    QTest::newRow("fido-pin") << "Enter PIN for ED25519-SK key /home/a/.ssh/id: "
                              << int(PromptKind::Other);
    QTest::newRow("unknown") << "Favourite colour: " << int(PromptKind::Other);
}

void CoreTest::classify()
{
    QFETCH(QString, prompt);
    QFETCH(int, kind);
    QCOMPARE(int(askpass::classify(prompt)), kind);
}

QString CoreTest::runHelper(const QString &askpassFile, const QString &prompt, int *exitCode)
{
    QProcess process;
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("SSHMANAGER_ASKPASS_FILE"), askpassFile);
    environment.remove(QStringLiteral("SSH_ASKPASS_PROMPT"));
    process.setProcessEnvironment(environment);
    process.start(QStringLiteral(SSHMANAGER_EXE), {prompt});
    if (!process.waitForFinished(10000)) {
        process.kill();
        process.waitForFinished();
        return QStringLiteral("<timeout>");
    }
    if (exitCode)
        *exitCode = process.exitCode();
    return QString::fromUtf8(process.readAllStandardOutput()).trimmed();
}

// One QProcess per row: a new parent process each time is not guaranteed on
// every platform (the test process is the parent), so every row uses its own
// askpass file and therefore its own attempt counters.
void CoreTest::helperAnswers_data()
{
    QTest::addColumn<QString>("prompt");
    QTest::addColumn<QString>("expected");

    QTest::newRow("destination password") << "alice@db.example.com's password: " << "pw-db";
    QTest::newRow("jump host password") << "(bob@bastion) Password: " << "pw-bastion";
    QTest::newRow("longest host wins") << "carol@db.example.com.backup's password: "
                                       << "pw-backup";
    QTest::newRow("passphrase by key path") << "Enter passphrase for key 'C:\\run\\key-hop.tmp': "
                                            << "pp-bastion";
    QTest::newRow("totp for destination") << "(alice@db.example.com) Verification code: "
                                          << "<totp>";
}

void CoreTest::helperAnswers()
{
    QFETCH(QString, prompt);
    QFETCH(QString, expected);

    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString file = dir.filePath(QStringLiteral("askpass.json"));

    const QString secret = QStringLiteral("JBSWY3DPEHPK3PXP");
    QJsonObject destination{{QStringLiteral("name"), QStringLiteral("DB")},
                            {QStringLiteral("host"), QStringLiteral("db.example.com")},
                            {QStringLiteral("user"), QStringLiteral("alice")},
                            {QStringLiteral("password"), QStringLiteral("pw-db")},
                            {QStringLiteral("otp"), QStringLiteral("totp")},
                            {QStringLiteral("totpSecret"), secret}};
    QJsonObject bastion{{QStringLiteral("name"), QStringLiteral("Bastion")},
                        {QStringLiteral("host"), QStringLiteral("bastion")},
                        {QStringLiteral("user"), QStringLiteral("bob")},
                        {QStringLiteral("password"), QStringLiteral("pw-bastion")},
                        {QStringLiteral("passphrase"), QStringLiteral("pp-bastion")},
                        {QStringLiteral("key"), QStringLiteral("C:/run/key-hop.tmp")}};
    QJsonObject backup{{QStringLiteral("host"), QStringLiteral("db.example.com.backup")},
                       {QStringLiteral("user"), QStringLiteral("carol")},
                       {QStringLiteral("password"), QStringLiteral("pw-backup")}};
    QJsonObject root{{QStringLiteral("entries"), QJsonArray{destination, bastion, backup}}};
    QFile out(file);
    QVERIFY(out.open(QIODevice::WriteOnly));
    out.write(QJsonDocument(root).toJson());
    out.close();

    int exitCode = -1;
    const QString answer = runHelper(file, prompt, &exitCode);
    QCOMPARE(exitCode, 0);
    if (expected == QLatin1String("<totp>")) {
        totp::Settings settings;
        settings.secret = secret;
        // The code may roll over between the run and this check.
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        QVERIFY2(answer == totp::code(settings, now) || answer == totp::code(settings, now - 30),
                 qPrintable(answer));
    } else {
        QCOMPARE(answer, expected);
    }
    QVERIFY(QFile::exists(file + QStringLiteral(".state")));
}

// Session log filter (SessionLog): terminal output to plain text lines.
void CoreTest::logFilter_data()
{
    QTest::addColumn<QString>("input");
    QTest::addColumn<QString>("expected");

    const QString esc = QStringLiteral("\x1b");
    QTest::newRow("plain") << "hello\r\nworld\r\n" << "hello\nworld\n";
    QTest::newRow("colours") << esc + "[1;32muser@host" + esc + "[0m:~$ ls\r\n"
                             << "user@host:~$ ls\n";
    QTest::newRow("progress bar") << "10%\r50%\r100%\r\n" << "100%\n";
    QTest::newRow("backspace") << "lss\b \b\r\n" << "ls\n";
    QTest::newRow("erase line") << "old text\r" + esc + "[Knew\r\n" << "new\n";
    QTest::newRow("title osc") << esc + "]0;user@host: ~\x07$ pwd\r\n" << "$ pwd\n";
    QTest::newRow("alternate screen")
        << "$ vim\r\n" + esc + "[?1049h" + esc + "[Hfile content\r\n" + esc + "[?1049l$ \r\n"
        << "$ vim\n[programma a schermo intero: output non registrato]\n$\n";
    QTest::newRow("tab") << "a\tb\r\n" << "a       b\n";
    QTest::newRow("incomplete line") << "no newline" << "";
}

void CoreTest::logFilter()
{
    QFETCH(QString, input);
    QFETCH(QString, expected);
    QCOMPARE(SessionLog::filterForTest(input), expected);
}

void CoreTest::puttyUnescape()
{
    QCOMPARE(foreignimport::unescapePuttyName(QStringLiteral("My%20server")),
             QStringLiteral("My server"));
    QCOMPARE(foreignimport::unescapePuttyName(QStringLiteral("a%5Cb%25c")), QStringLiteral("a\\b%c"));
    QCOMPARE(foreignimport::unescapePuttyName(QStringLiteral("end%2")), QStringLiteral("end%2"));
}

// A regedit export (UTF-16 with BOM, CRLF), as made on another computer.
void CoreTest::puttyRegFile()
{
    const QString text = QStringLiteral(
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions]\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Default%20Settings]\r\n"
        "\"HostName\"=\"\"\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\Web%20server]\r\n"
        "\"HostName\"=\"deploy@web.example.com\"\r\n"
        "\"PortNumber\"=dword:00000822\r\n"
        "\"Protocol\"=\"ssh\"\r\n"
        "\"PublicKeyFile\"=\"C:\\\\Keys\\\\web.ppk\"\r\n"
        "\"PortForwardings\"=\"L8080=localhost:80,4L127.0.0.1:5433=db:5432,R2222=localhost:22,D1080,Xbad\"\r\n"
        "\"X11Forward\"=dword:00000001\r\n"
        "\"Colour0\"=hex:01,02,\\\r\n  03,04\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\bastion]\r\n"
        "\"HostName\"=\"bastion.example.com\"\r\n"
        "\"UserName\"=\"ops\"\r\n"
        "\"PortNumber\"=dword:00000016\r\n"
        "\"Protocol\"=\"ssh\"\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\internal]\r\n"
        "\"HostName\"=\"10.0.0.5\"\r\n"
        "\"UserName\"=\"root\"\r\n"
        "\"Protocol\"=\"ssh\"\r\n"
        "\"ProxyMethod\"=dword:00000006\r\n"
        "\"ProxyHost\"=\"bastion\"\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\switch]\r\n"
        "\"HostName\"=\"192.168.1.2\"\r\n"
        "\"Protocol\"=\"telnet\"\r\n");
    QByteArray data("\xFF\xFE", 2);
    data.append(reinterpret_cast<const char *>(text.utf16()), text.size() * 2);

    QString error;
    const QVector<foreignimport::PuttySession> sessions = foreignimport::parsePuttyRegFile(data, &error);
    QCOMPARE(sessions.size(), 5);
    QCOMPARE(sessions.at(1).name, QStringLiteral("Web server"));
    QCOMPARE(sessions.at(1).values.value(QStringLiteral("PortNumber")).toInt(), 0x822);
    QCOMPARE(sessions.at(1).values.value(QStringLiteral("PublicKeyFile")).toString(),
             QStringLiteral("C:\\Keys\\web.ppk"));

    // "bastion" is already saved: it keeps its id.
    ConnectionStore current;
    Node existing;
    existing.kind = Node::Kind::Host;
    existing.id = existing.conn.id = QStringLiteral("existing-bastion");
    existing.conn.host = QStringLiteral("bastion.example.com");
    existing.conn.user = QStringLiteral("ops");
    existing.conn.port = 22;
    current.root.children.append(existing);

    QStringList warnings;
    const ConnectionStore store = foreignimport::fromPutty(sessions, current, &warnings);
    QCOMPARE(store.root.children.size(), 3); // Default Settings and telnet skipped

    const Connection &web = store.root.children.at(0).conn;
    QCOMPARE(web.name, QStringLiteral("Web server"));
    QCOMPARE(web.host, QStringLiteral("web.example.com"));
    QCOMPARE(web.user, QStringLiteral("deploy"));
    QCOMPARE(web.port, quint16(2082));
    QCOMPARE(web.auth, AuthType::KeyFile);
    QCOMPARE(web.tunnels.size(), 4);
    QCOMPARE(web.tunnels.at(0).type, TunnelType::Local);
    QCOMPARE(web.tunnels.at(0).localPort, quint16(8080));
    QCOMPARE(web.tunnels.at(0).remoteHost, QStringLiteral("localhost"));
    QCOMPARE(web.tunnels.at(1).localAddress, QStringLiteral("127.0.0.1"));
    QCOMPARE(web.tunnels.at(1).remoteHost, QStringLiteral("db"));
    QCOMPARE(web.tunnels.at(1).remotePort, quint16(5432));
    QCOMPARE(web.tunnels.at(2).type, TunnelType::Remote);
    QCOMPARE(web.tunnels.at(2).remotePort, quint16(2222));
    QCOMPARE(web.tunnels.at(2).localPort, quint16(22));
    QCOMPARE(web.tunnels.at(3).type, TunnelType::Dynamic);
    QCOMPARE(web.tunnels.at(3).localPort, quint16(1080));

    const Connection &bastion = store.root.children.at(1).conn;
    QCOMPARE(bastion.id, QStringLiteral("existing-bastion"));
    QVERIFY(bastion.jumpHost);
    QCOMPARE(bastion.auth, AuthType::Password);

    const Connection &internal = store.root.children.at(2).conn;
    QCOMPARE(internal.jumpId, QStringLiteral("existing-bastion"));

    const QString all = warnings.join(QLatin1Char('\n'));
    QVERIFY2(all.contains(QStringLiteral("telnet")) && all.contains(QStringLiteral("switch")), qPrintable(all));
    QVERIFY2(all.contains(QStringLiteral(".ppk")), qPrintable(all));
    QCOMPARE(web.ssh.x11, SshOptions::X11::Trusted);
    QVERIFY2(!all.contains(QStringLiteral("X11")), qPrintable(all));
    QVERIFY2(all.contains(QStringLiteral("Xbad")), qPrintable(all));
}

// Read-only: the current user's PuTTY sessions, when there are any, are read
// and converted without errors. Only counts are printed.
void CoreTest::puttyRegistrySmoke()
{
#ifdef _WIN32
    QString error;
    const QVector<foreignimport::PuttySession> sessions = foreignimport::readPuttyRegistry(&error);
    if (sessions.isEmpty())
        QSKIP("no PuTTY sessions on this computer");
    QStringList warnings;
    const ConnectionStore store = foreignimport::fromPutty(sessions, ConnectionStore(), &warnings);
    QVector<const Connection *> connections;
    store.collectConnections(connections);
    for (const Connection *connection : std::as_const(connections)) {
        QVERIFY(!connection->host.isEmpty());
        QVERIFY(!connection->user.isEmpty());
        QVERIFY(connection->port > 0);
    }
    qInfo("PuTTY sessions: %d, connections: %d, warnings: %d", int(sessions.size()),
          int(connections.size()), int(warnings.size()));
#else
    QSKIP("Windows only");
#endif
}

void CoreTest::localShells()
{
#ifdef _WIN32
    // wsl.exe --list --quiet: UTF-16LE, CRLF, Docker's distributions skipped.
    const QString text = QStringLiteral("Ubuntu\r\ndocker-desktop\r\nDebian\r\n\r\n");
    const QByteArray utf16(reinterpret_cast<const char *>(text.utf16()), text.size() * 2);
    QCOMPARE(localshells::parseWslList(utf16), QStringList({"Ubuntu", "Debian"}));
    QCOMPARE(localshells::parseWslList("Ubuntu\nkali-linux\n"), QStringList({"Ubuntu", "kali-linux"}));

    const QVector<localshells::Shell> &shells = localshells::available();
    QVERIFY(!shells.isEmpty());
    QCOMPARE(shells.first().id, QStringLiteral("cmd")); // the previous behaviour stays the default
    QStringList ids;
    for (const localshells::Shell &shell : shells) {
        QVERIFY2(QFileInfo(shell.program).isFile(), qPrintable(shell.program));
        ids << shell.id;
    }
    QVERIFY(ids.contains(QStringLiteral("powershell")));
    qInfo("shells: %s", qPrintable(ids.join(QStringLiteral(", "))));
#else
    QCOMPARE(localshells::parseEtcShells("# comment\n/bin/sh\n/bin/bash\n/usr/sbin/nologin\n/bin/false\n"),
             QStringList({"/bin/sh", "/bin/bash"}));
    QVERIFY(!localshells::available().isEmpty());
#endif
}

void CoreTest::sshOptionValidation_data()
{
    QTest::addColumn<QString>("option");
    QTest::addColumn<QString>("normalized"); // empty: rejected

    QTest::newRow("equals") << "Ciphers=aes256-gcm@openssh.com" << "Ciphers=aes256-gcm@openssh.com";
    QTest::newRow("space") << "  HostKeyAlgorithms +ssh-rsa " << "HostKeyAlgorithms=+ssh-rsa";
    QTest::newRow("spaces in value") << "SetEnv FOO=bar BAZ=1" << "SetEnv=FOO=bar BAZ=1";
    QTest::newRow("ProxyCommand") << "ProxyCommand=calc.exe" << "";
    QTest::newRow("lowercase LocalCommand") << "localcommand touch /tmp/x" << "";
    QTest::newRow("PermitLocalCommand") << "PermitLocalCommand=yes" << "";
    QTest::newRow("KnownHostsCommand") << "KnownHostsCommand=/bin/sh" << "";
    QTest::newRow("PKCS11Provider") << "PKCS11Provider=C:\\evil.dll" << "";
    QTest::newRow("SecurityKeyProvider") << "SecurityKeyProvider=/tmp/x.so" << "";
    QTest::newRow("Include") << "Include ~/.ssh/other" << "";
    QTest::newRow("StrictHostKeyChecking") << "StrictHostKeyChecking=no" << "";
    QTest::newRow("Hostname") << "HostName=elsewhere" << "";
    QTest::newRow("no value") << "Compression" << "";
    QTest::newRow("newline") << "Ciphers=a\nProxyCommand=x" << "";
    QTest::newRow("not a key") << "-oProxyCommand=x" << "";
}

void CoreTest::sshOptionValidation()
{
    QFETCH(QString, option);
    QFETCH(QString, normalized);
    QString result;
    QString error;
    const bool ok = sshoptions::validate(option, &result, &error);
    QCOMPARE(ok, !normalized.isEmpty());
    if (ok)
        QCOMPARE(result, normalized);
    else
        QVERIFY(!error.isEmpty());
}

// The options reach the ssh command line where they apply, and a forbidden
// option stored in the vault (an imported archive) blocks the connection.
void CoreTest::sshOptionArguments()
{
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());

    Connection connection;
    connection.id = QStringLiteral("o1");
    connection.name = QStringLiteral("Options");
    connection.host = QStringLiteral("server.example.com");
    connection.user = QStringLiteral("alice");
    connection.auth = AuthType::Agent;
    connection.ssh.compression = true;
    connection.ssh.forwardAgent = true;
    connection.ssh.x11 = SshOptions::X11::Trusted;
    connection.ssh.keepAliveSeconds = 60;
    connection.ssh.extra = {QStringLiteral("HostKeyAlgorithms=+ssh-rsa")};
    TunnelConfig tunnel;
    connection.tunnels = {tunnel};

    const auto joined = [](const QStringList &args) { return args.join(QLatin1Char(' ')); };
    const auto cleanup = [](const QStringList &files) {
        for (const QString &file : files)
            QFile::remove(file);
    };

    const SshPlan session = buildSshPlan(connection, {}, runtime.path());
    QVERIFY2(session.valid, qPrintable(session.error));
    const QString args = joined(session.args);
    QVERIFY2(args.contains(QStringLiteral("-C")), qPrintable(args));
    QVERIFY2(args.contains(QStringLiteral("-Y")), qPrintable(args));
    QVERIFY2(args.contains(QStringLiteral("ForwardAgent=yes")), qPrintable(args));
    QVERIFY2(args.contains(QStringLiteral("ServerAliveInterval=60")), qPrintable(args));
    QVERIFY2(args.contains(QStringLiteral("-o HostKeyAlgorithms=+ssh-rsa")), qPrintable(args));
#ifdef _WIN32
    QVERIFY(session.environment.contains(QStringLiteral("DISPLAY=localhost:0.0")));
#endif
    cleanup(session.temporaryFiles);

    // Background tunnels: no X11, no agent forwarding.
    const SshPlan tunnels = buildTunnelPlan(connection, {}, runtime.path());
    QVERIFY2(tunnels.valid, qPrintable(tunnels.error));
    QVERIFY(!tunnels.args.contains(QStringLiteral("-Y")));
    QVERIFY(!joined(tunnels.args).contains(QStringLiteral("ForwardAgent")));
    QVERIFY(tunnels.args.contains(QStringLiteral("-C")));
    cleanup(tunnels.temporaryFiles);

    // File transfer: compression only.
    const SftpPlan sftp = buildSftpPlan(connection, {}, runtime.path());
    QVERIFY2(sftp.valid, qPrintable(sftp.error));
    QVERIFY(sftp.args.contains(QStringLiteral("-C")));
    QVERIFY(!sftp.args.contains(QStringLiteral("-Y")));
    cleanup(sftp.temporaryFiles);

    // Keepalive off: no ServerAlive options at all.
    connection.ssh.keepAliveSeconds = 0;
    const SshPlan noKeepAlive = buildCommandPlan(connection, {}, runtime.path());
    QVERIFY(!joined(noKeepAlive.args).contains(QStringLiteral("ServerAlive")));
    cleanup(noKeepAlive.temporaryFiles);

    // A forbidden option, on the destination or on a jump host.
    connection.ssh.extra = {QStringLiteral("ProxyCommand=calc.exe")};
    const SshPlan blocked = buildSshPlan(connection, {}, runtime.path());
    QVERIFY(!blocked.valid);
    QVERIFY2(blocked.error.contains(QStringLiteral("ProxyCommand")), qPrintable(blocked.error));
    QVERIFY(blocked.temporaryFiles.isEmpty());

    connection.ssh.extra.clear();
    Connection hop = connection;
    hop.id = QStringLiteral("hop");
    hop.ssh.extra = {QStringLiteral("LocalCommand=calc.exe")};
    const SshPlan blockedHop = buildSshPlan(connection, {hop}, runtime.path());
    QVERIFY(!blockedHop.valid);
    QVERIFY(QDir(runtime.path()).isEmpty()); // no credentials written
}

// Optional end-to-end check against a disposable sshd (for example a Docker
// container): SSHM_E2E_PORT, SSHM_E2E_USER and SSHM_E2E_PASSWORD on
// 127.0.0.1. The real plan is used, with a temporary known_hosts so that the
// test server never lands in the user's one.
void CoreTest::sshOptionsAgainstServer()
{
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    if (port <= 0)
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER and SSHM_E2E_PASSWORD to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());

    Connection connection;
    connection.id = QStringLiteral("e2e");
    connection.name = QStringLiteral("e2e");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;
    connection.ssh.compression = true;
    connection.ssh.forwardAgent = true;
    connection.ssh.x11 = SshOptions::X11::Trusted;
    connection.ssh.keepAliveSeconds = 15;
    connection.ssh.extra = {QStringLiteral("SetEnv=SSHM_MARK=options-ok")};

    SshPlan plan = buildSshPlan(connection, {}, runtime.path());
    QVERIFY2(plan.valid, qPrintable(plan.error));
    const QString knownHosts = runtime.filePath(QStringLiteral("known_hosts"));
    for (QString &arg : plan.args) {
        if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
            arg = QStringLiteral("UserKnownHostsFile=") + knownHosts;
        else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
            arg = QStringLiteral("StrictHostKeyChecking=accept-new");
    }
    plan.args << QStringLiteral("echo DISPLAY=$DISPLAY; echo MARK=$SSHM_MARK");

    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    for (const QString &entry : std::as_const(plan.environment)) {
        const int equals = entry.indexOf(QLatin1Char('='));
        environment.insert(entry.left(equals), entry.mid(equals + 1));
    }
    environment.insert(QStringLiteral("SSH_ASKPASS"), QStringLiteral(SSHMANAGER_EXE));
    QProcess ssh;
    ssh.setProcessEnvironment(environment);
    ssh.start(plan.program, plan.args);
    QVERIFY(ssh.waitForFinished(30000));
    const QString out = QString::fromUtf8(ssh.readAllStandardOutput());
    const QString err = QString::fromUtf8(ssh.readAllStandardError());
    for (const QString &file : std::as_const(plan.temporaryFiles))
        QFile::remove(file);
    QVERIFY2(ssh.exitCode() == 0, qPrintable(err));
    // X11 forwarding accepted: the server sets a forwarded display.
    QVERIFY2(out.contains(QRegularExpression(QStringLiteral("DISPLAY=localhost:\\d+"))),
             qPrintable(out + err));
    QVERIFY2(out.contains(QStringLiteral("MARK=options-ok")), qPrintable(out + err));
    qInfo("%s", qPrintable(out.simplified()));
}

void CoreTest::logRules()
{
    SessionLog::setLogAllSessions(false);
    SessionLog::setLogTags({QStringLiteral(" Produzione "), QStringLiteral("produzione"), QString()});
    QCOMPARE(SessionLog::logTags(), QStringList{QStringLiteral("Produzione")});

    QVERIFY(SessionLog::shouldLog(true, {}));
    QVERIFY(!SessionLog::shouldLog(false, {QStringLiteral("test")}));
    QVERIFY(SessionLog::shouldLog(false, {QStringLiteral("web"), QStringLiteral("PRODUZIONE")}));
    SessionLog::setLogAllSessions(true);
    QVERIFY(SessionLog::shouldLog(false, {}));
    SessionLog::setLogAllSessions(false);
    SessionLog::setLogTags({});
}

// Only SSH Manager's own, expired log files are deleted.
void CoreTest::logRetention()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const auto make = [&](const QString &name, int daysOld) {
        const QString path = dir.filePath(name);
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly))
            return false;
        file.write("x");
        file.flush(); // a write at close would reset the time
        const QDateTime time = QDateTime::currentDateTime().addDays(-daysOld);
        return file.setFileTime(time, QFileDevice::FileModificationTime);
    };
    QVERIFY(make(QStringLiteral("2026-01-01_10-00-00_web.log"), 100));     // expired
    QVERIFY(make(QStringLiteral("2026-11-20_10-00-00_web.log"), 5));       // recent
    QVERIFY(make(QStringLiteral("notes.log"), 100));                       // not ours
    QVERIFY(make(QStringLiteral("2026-01-01_10-00-00_saved.txt"), 100));   // "Save output"
    QVERIFY(QDir(dir.path()).mkdir(QStringLiteral("2026-01-01_10-00-00_dir.log")));

    QCOMPARE(SessionLog::purgeOld(dir.path(), 0), 0); // keep forever
    QCOMPARE(SessionLog::purgeOld(dir.path(), 30), 1);
    QVERIFY(!QFile::exists(dir.filePath(QStringLiteral("2026-01-01_10-00-00_web.log"))));
    QVERIFY(QFile::exists(dir.filePath(QStringLiteral("2026-11-20_10-00-00_web.log"))));
    QVERIFY(QFile::exists(dir.filePath(QStringLiteral("notes.log"))));
    QVERIFY(QFile::exists(dir.filePath(QStringLiteral("2026-01-01_10-00-00_saved.txt"))));
    QVERIFY(QFileInfo(dir.filePath(QStringLiteral("2026-01-01_10-00-00_dir.log"))).isDir());
}

// A real vault: backups are made only when due or forced and when the
// contents changed, rotated, and a restored backup opens with its password.
void CoreTest::vaultBackups()
{
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString vaultPath = dir.filePath(QStringLiteral("vault.db"));
    const QString folder = dir.filePath(QStringLiteral("backups"));
    const QByteArray password("correct horse battery staple");
    QString error;

    // Nothing to back up before the vault exists.
    QVERIFY(vaultbackup::makeIfDue(vaultPath, folder, 3, 86400, true, &error).isEmpty());
    QVERIFY(error.isEmpty());

    Vault vault(vaultPath);
    QVERIFY2(vault.create(password, QByteArray(R"({"version":4,"root":{"id":"root","type":"folder","children":[]}})"), &error),
             qPrintable(error));
    const QByteArray original = [&] {
        QFile f(vaultPath);
        return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray();
    }();

    const QString first = vaultbackup::makeIfDue(vaultPath, folder, 3, 86400, false, &error);
    QVERIFY2(!first.isEmpty(), qPrintable(error));
    // Too recent, and identical even when forced.
    QVERIFY(vaultbackup::makeIfDue(vaultPath, folder, 3, 86400, false, &error).isEmpty());
    QVERIFY(vaultbackup::makeIfDue(vaultPath, folder, 3, 86400, true, &error).isEmpty());

    // New contents: forced backups, rotated to the newest 3.
    for (int i = 0; i < 4; ++i) {
        QVERIFY(vault.save(QByteArray(R"({"version":4,"root":{"id":"root","type":"folder","children":[]},"n":)")
                               + QByteArray::number(i) + "}",
                           &error));
        QVERIFY2(!vaultbackup::makeIfDue(vaultPath, folder, 3, 86400, true, &error).isEmpty(),
                 qPrintable(error));
    }
    const QVector<vaultbackup::Entry> entries = vaultbackup::list(folder);
    QCOMPARE(entries.size(), 3);
    QVERIFY(!QFile::exists(first)); // the oldest went first
    // Newest first, even within the same second.
    QFile newest(entries.first().path);
    QVERIFY(newest.open(QIODevice::ReadOnly));
    QFile current(vaultPath);
    QVERIFY(current.open(QIODevice::ReadOnly));
    QCOMPARE(newest.readAll(), current.readAll());
    newest.close();
    current.close();

    // Restore the oldest kept backup and open it with the password.
    vault.lock();
    QVERIFY2(vaultbackup::restore(entries.last().path, vaultPath, &error), qPrintable(error));
    Vault restored(vaultPath);
    QByteArray payload;
    QVERIFY2(restored.unlock(password, &payload, &error), qPrintable(error));
    QVERIFY(payload.contains("\"n\":1"));
    restored.lock();
    QVERIFY(original != payload); // different from the very first version

    QVERIFY(!vaultbackup::restore(dir.filePath(QStringLiteral("missing.db")), vaultPath, &error));
    QCOMPARE(vaultbackup::prune(folder, 1), 2);
    QCOMPARE(vaultbackup::list(folder).size(), 1);
}

void CoreTest::tmuxCommands()
{
    QCOMPARE(tmux::baseName(QStringLiteral("Web Server (prod)")), QStringLiteral("sshm-web-server-prod"));
    QCOMPARE(tmux::baseName(QStringLiteral("***")), QStringLiteral("sshm-session"));
    QCOMPARE(tmux::baseName(QString(60, QLatin1Char('a'))).size(), 5 + 40);

    const QString plain = tmux::remoteCommand(QStringLiteral("sshm-web"), QString());
    QVERIFY(plain.startsWith(QStringLiteral("exec sh -c '")));
    QVERIFY2(plain.contains(QStringLiteral("new-session -A -s '\\''sshm-web'\\''")), qPrintable(plain));

    // A startup command with quotes survives both quoting levels.
    const QString startup = tmux::remoteCommand(QStringLiteral("sshm-web"), QStringLiteral("echo 'hi' && cd /srv"));
    QVERIFY2(startup.contains(QStringLiteral("echo")), qPrintable(startup));
    QCOMPARE(startup.count(QStringLiteral("cd /srv")), 2); // in tmux, and without tmux
    QCOMPARE(tmux::killCommand(QStringLiteral("sshm-web")), QStringLiteral("tmux kill-session -t 'sshm-web'"));

    // The plan of a tmux session asks for a terminal and carries the command.
    QTemporaryDir runtime;
    Connection connection;
    connection.id = QStringLiteral("t");
    connection.host = QStringLiteral("example.com");
    connection.user = QStringLiteral("alice");
    connection.auth = AuthType::Agent;
    connection.useTmux = true;
    connection.tmuxSession = QStringLiteral("sshm-web");
    const SshPlan plan = buildSshPlan(connection, {}, runtime.path());
    QVERIFY(plan.valid);
    QVERIFY(plan.args.contains(QStringLiteral("-t")));
    QCOMPARE(plan.args.last(), plain);
    for (const QString &file : plan.temporaryFiles)
        QFile::remove(file);
}

// "Follow the terminal folder": the remote command and the reported URLs.
void CoreTest::followDirectory()
{
    QString host;
    QString path;
    QVERIFY(osc7::parse(QUrl::fromUserInput("file://Srv01/home/a%20b/%23x%3F%25"), &host, &path));
    QCOMPARE(host, QStringLiteral("srv01"));
    QCOMPARE(path, QStringLiteral("/home/a b/#x?%"));
    QVERIFY(osc7::parse(QUrl::fromUserInput("file:///tmp"), &host, &path));
    QCOMPARE(host, QString());
    QCOMPARE(path, QStringLiteral("/tmp"));
    QVERIFY(osc7::parse(QUrl::fromUserInput("file://srv/home/caffè"), &host, &path));
    QCOMPARE(path, QStringLiteral("/home/caffè"));
    QVERIFY(!osc7::parse(QUrl::fromUserInput("http://srv/home"), &host, &path));
    QVERIFY(!osc7::parse(QUrl(), &host, &path));

    const QString command = osc7::remoteCommand(QStringLiteral("cd '/srv/www'"));
    QVERIFY(command.startsWith(QStringLiteral("exec sh -c '")));
    QVERIFY2(command.contains(QStringLiteral("export PROMPT_COMMAND")), qPrintable(command));
    QVERIFY2(command.contains(QStringLiteral("/srv/www")), qPrintable(command));
    QVERIFY(command.endsWith(QStringLiteral("exec \"${SHELL:-/bin/sh}\" -l'")));

    QTemporaryDir runtime;
    Connection connection;
    connection.id = QStringLiteral("f");
    connection.host = QStringLiteral("example.com");
    connection.user = QStringLiteral("alice");
    connection.auth = AuthType::Agent;
    connection.followDirectory = true;
    SshPlan plan = buildSshPlan(connection, {}, runtime.path());
    QVERIFY(plan.valid);
    QVERIFY(plan.args.contains(QStringLiteral("-t")));
    QCOMPARE(plan.args.last(), osc7::remoteCommand(QString()));
    for (const QString &file : plan.temporaryFiles)
        QFile::remove(file);

    // Inside tmux: through the passthrough, and for windows opened later too.
    QVERIFY(osc7::promptCommand().contains(QStringLiteral("allow-passthrough")));
    connection.useTmux = true;
    connection.tmuxSession = QStringLiteral("sshm-f");
    plan = buildSshPlan(connection, {}, runtime.path());
    const QString inTmux = tmux::remoteCommand(QStringLiteral("sshm-f"), QString(), true);
    QCOMPARE(plan.args.last(), inTmux);
    QVERIFY2(inTmux.contains(QStringLiteral("set-option default-command")), qPrintable(inTmux));
    // First window, later windows, and without tmux.
    QCOMPARE(inTmux.count(QStringLiteral("export PROMPT_COMMAND")), 3);
    // bash and zsh report from after the user's startup files.
    QVERIFY(command.contains(QStringLiteral("--rcfile")));
    QVERIFY(command.contains(QStringLiteral("ZDOTDIR")));
    QVERIFY(command.contains(QStringLiteral("precmd_functions")));
    QVERIFY(!tmux::remoteCommand(QStringLiteral("sshm-f"), QString()).contains(QStringLiteral("PROMPT_COMMAND")));
    for (const QString &file : plan.temporaryFiles)
        QFile::remove(file);

    // Saved in the vault and read back.
    connection.useTmux = false;
    ConnectionStore store;
    Node node;
    node.kind = Node::Kind::Host;
    node.id = connection.id;
    node.name = QStringLiteral("f");
    node.conn = connection;
    store.root.children.append(node);
    ConnectionStore copy;
    QString error;
    QVERIFY2(copy.fromJson(store.toJson(), &error), qPrintable(error));
    QVERIFY(copy.findConnection(connection.id));
    QVERIFY(copy.findConnection(connection.id)->followDirectory);
    store.findConnection(connection.id)->followDirectory = false;
    QVERIFY(copy.fromJson(store.toJson(), &error));
    QVERIFY(!copy.findConnection(connection.id)->followDirectory);
}

// Which session ends are worth an automatic reconnection.
void CoreTest::sessionEndNetwork_data()
{
    QTest::addColumn<int>("exitCode");
    QTest::addColumn<bool>("crashed");
    QTest::addColumn<bool>("local");
    QTest::addColumn<QString>("output");
    QTest::addColumn<bool>("network");

    QTest::newRow("timeout") << 255 << false << false << "Timeout, server 10.0.0.5 not responding.\r\n" << true;
    QTest::newRow("reset (Windows)") << 255 << false << false
                                     << "client_loop: send disconnect: Connection reset\r\n" << true;
    QTest::newRow("broken pipe") << 255 << false << false << "packet_write_wait: Broken pipe\r\n" << true;
    QTest::newRow("refused (restart)") << 255 << false << false
                                       << "ssh: connect to host web port 22: Connection refused\r\n" << true;
    QTest::newRow("dns (vpn down)") << 255 << false << false
                                    << "ssh: Could not resolve hostname web.internal: unknown\r\n" << true;
    QTest::newRow("closed by server") << 255 << false << false
                                      << "Connection closed by 10.0.0.5 port 22\r\n" << true;
    QTest::newRow("closed by remote (Windows -1)")
        << -1 << false << false
        << "carol@srv:~$ Connection to 127.0.0.1 closed by remote host.\r\nConnection to 127.0.0.1 closed.\r\n"
        << true;
    QTest::newRow("auth") << 255 << false << false << "alice@web: Permission denied (publickey).\r\n" << false;
    QTest::newRow("host key") << 255 << false << false << "Host key verification failed.\r\n" << false;
    QTest::newRow("logout") << 0 << false << false << "logout\r\nConnection to web closed.\r\n" << false;
    QTest::newRow("tmux detach") << 0 << false << false << "[detached (from session sshm-web)]\r\n" << false;
    QTest::newRow("unknown 255") << 255 << false << false << "some other error\r\n" << false;
    QTest::newRow("crashed") << 1 << true << false << "Connection reset\r\n" << false;
    QTest::newRow("local shell") << 255 << false << true << "Connection reset\r\n" << false;
}

void CoreTest::sessionEndNetwork()
{
    QFETCH(int, exitCode);
    QFETCH(bool, crashed);
    QFETCH(bool, local);
    QFETCH(QString, output);
    QFETCH(bool, network);
    QCOMPARE(sessionend::describe(true, exitCode, crashed, output, local).network, network);
}

void CoreTest::monitorSamples()
{
    QVERIFY(monitor::script(7).contains("sleep 7"));
    QVERIFY(monitor::script(7).contains("@@sample"));

    // What the loop prints on a Linux server (one block).
    const QByteArray first =
        "cpus 4\n"
        "cpu  1000 0 500 8000 500 0 0 0 0 0\n"
        "load 0.42 0.30 0.20 1/123 4567\n"
        "MemTotal:        8000000 kB\n"
        "MemAvailable:    6000000 kB\n"
        "disk /dev/sda1 100000000 63000000 37000000 63% /\n"
        "net 1000000 200000\n"
        "users 2\n";
    const monitor::Sample a = monitor::parse(first);
    QCOMPARE(a.cpus, 4);
    QCOMPARE(a.cpuTotal, qint64(10000));
    QCOMPARE(a.cpuIdle, qint64(8500));
    QCOMPARE(a.load1, 0.42);
    QCOMPARE(a.memTotalKb, qint64(8000000));
    QCOMPARE(a.diskPercent, 63);
    QCOMPARE(a.rxBytes, qint64(1000000));
    QCOMPARE(a.users, 2);

    // The first sample has no CPU or network rate.
    const monitor::Stats only = monitor::compute(monitor::Sample(), a, 0);
    QCOMPARE(only.cpuPercent, -1.0);
    QCOMPARE(only.rxPerSecond, -1.0);
    QCOMPARE(only.memPercent(), 25);

    // 5 s later: 1000 jiffies, 250 idle -> 75% busy; 512 KB/s down.
    monitor::Sample b = a;
    b.cpuTotal += 1000;
    b.cpuIdle += 250;
    b.rxBytes += 5 * 512 * 1024;
    b.txBytes += 5 * 1024;
    const monitor::Stats stats = monitor::compute(a, b, 5000);
    QCOMPARE(qRound(stats.cpuPercent), 75);
    QCOMPARE(qRound(stats.rxPerSecond), 512 * 1024);
    QCOMPARE(monitor::formatRate(stats.rxPerSecond), QLocale().toString(512.0, 'f', 0) + " KB/s");
    QCOMPARE(monitor::formatRate(stats.txPerSecond), QLocale().toString(1.0, 'f', 0) + " KB/s");

    const monitor::Colors colors{QColor(Qt::yellow), QColor(Qt::red)};
    const QString html = monitor::formatHtml(stats, colors);
    QVERIFY2(html.contains("CPU 75%"), qPrintable(html));
    QVERIFY2(html.contains(QColor(Qt::yellow).name()), qPrintable(html)); // 75% is a warning
    QVERIFY(html.contains("Utenti 2"));
    QVERIFY(html.contains("Disco / 63%"));

    // Counters that went down (reboot): no rate rather than a nonsense one.
    monitor::Sample rebooted = b;
    rebooted.rxBytes = 10;
    QCOMPARE(monitor::compute(b, rebooted, 5000).rxPerSecond, -1.0);

    // A minimal system (busybox, no /proc/stat): only what is there.
    const monitor::Sample bare = monitor::parse("cpus 1\nload \nusers 0\n");
    QCOMPARE(bare.cpuTotal, qint64(-1));
    QCOMPARE(bare.load1, -1.0);
    QCOMPARE(monitor::formatHtml(monitor::compute(monitor::Sample(), bare, 0), colors),
             QStringLiteral("Utenti 0"));
}

void CoreTest::highlightRules()
{
    // The defaults are valid and find what they promise, as whole words.
    const QList<highlight::Rule> defaults = highlight::defaults();
    QCOMPARE(defaults.size(), 3);
    const auto compiled = highlight::compile(defaults);
    QCOMPARE(compiled.size(), 3);
    const auto matches = [&](int rule, const QString &text) {
        return compiled.at(rule).first.match(text).hasMatch();
    };
    QVERIFY(matches(0, "ssh: connect to host web port 22: Connection refused"));
    QVERIFY(matches(0, "E: Unable to fetch: ERROR 404"));       // case-insensitive
    QVERIFY(!matches(0, "an errorless run"));                     // whole words only
    QVERIFY(matches(1, "WARNING: the key changed"));
    QVERIFY(matches(2, "   Active: active (running) since Mon"));
    QVERIFY(!matches(2, "token"));

    // Saved and read back; an empty list stays empty (a choice), broken JSON
    // gives the defaults.
    QList<highlight::Rule> mine = defaults;
    mine[1].enabled = false;
    mine.append({QStringLiteral(R"(\bORA-\d+\b)"), QColor(Qt::magenta), true, true});
    QCOMPARE(highlight::decode(highlight::encode(mine)), mine);
    QVERIFY(highlight::decode(highlight::encode({})).isEmpty());
    QCOMPARE(highlight::decode(QStringLiteral("not json")), defaults);
    highlight::save(mine);
    QCOMPARE(highlight::load(), mine);
    QSettings().remove("highlight/rules");
    QCOMPARE(highlight::load(), defaults);

    // Disabled rules are left out; case sensitivity is honoured.
    const auto mineCompiled = highlight::compile(mine);
    QCOMPARE(mineCompiled.size(), 3);
    QVERIFY(mineCompiled.last().first.match("ORA-00942").hasMatch());
    QVERIFY(!mineCompiled.last().first.match("ora-00942").hasMatch());

    // Unusable patterns are refused (and skipped by compile()).
    QVERIFY(highlight::patternError(QStringLiteral(R"(\berror\b)")).isEmpty());
    QVERIFY(!highlight::patternError(QStringLiteral("(unclosed")).isEmpty());
    QVERIFY(!highlight::patternError(QStringLiteral("x*")).isEmpty()); // matches empty text
    QVERIFY(!highlight::patternError(QString()).isEmpty());
    QVERIFY(highlight::compile({{QStringLiteral("(bad"), QColor(Qt::red)}}).isEmpty());
}

// Keys made by the real ssh-keygen: type, size, protection and the same
// fingerprint ssh-keygen -l prints, read without asking anything.
void CoreTest::credentialKeys()
{
    QString keygen = QStandardPaths::findExecutable(QStringLiteral("ssh-keygen"));
#ifdef _WIN32
    if (keygen.isEmpty())
        keygen = QStandardPaths::findExecutable(QStringLiteral("ssh-keygen"),
                                                {qEnvironmentVariable("SystemRoot") + "\\System32\\OpenSSH"});
#endif
    if (keygen.isEmpty())
        QSKIP("ssh-keygen not found");
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const auto make = [&](const QString &name, const QStringList &args) {
        QProcess process;
        process.start(keygen, QStringList{"-q", "-f", dir.filePath(name), "-C", "test"} + args);
        process.waitForFinished(60000);
        return process.exitCode() == 0 && QFileInfo::exists(dir.filePath(name));
    };
    const auto read = [&](const QString &name) {
        QFile file(dir.filePath(name));
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    };
    const auto keygenFingerprint = [&](const QString &name) {
        QProcess process;
        process.start(keygen, {"-l", "-E", "sha256", "-f", dir.filePath(name + ".pub")});
        process.waitForFinished(30000);
        return QString::fromUtf8(process.readAllStandardOutput()).split(' ').value(1);
    };

    QVERIFY(make("ed", {"-t", "ed25519", "-N", ""}));
    credaudit::KeyInfo info = credaudit::inspectKey(read("ed"));
    QVERIFY2(info.readable, qPrintable(info.error));
    QCOMPARE(info.type, QStringLiteral("Ed25519"));
    QCOMPARE(info.protection, credaudit::KeyInfo::Protection::None);
    QCOMPARE(info.fingerprint, keygenFingerprint("ed"));
    QCOMPARE(credaudit::publicKeyFingerprint(read("ed.pub")), info.fingerprint);

    // With a passphrase: still type and fingerprint, nothing asked.
    QVERIFY(make("edpass", {"-t", "ed25519", "-N", "a passphrase"}));
    info = credaudit::inspectKey(read("edpass"));
    QVERIFY(info.readable);
    QCOMPARE(info.protection, credaudit::KeyInfo::Protection::Passphrase);
    QCOMPARE(info.fingerprint, keygenFingerprint("edpass"));

    QVERIFY(make("rsa1024", {"-t", "rsa", "-b", "1024", "-N", ""}));
    info = credaudit::inspectKey(read("rsa1024"));
    QCOMPARE(info.type, QStringLiteral("RSA"));
    QCOMPARE(info.bits, 1024);
    QCOMPARE(info.fingerprint, keygenFingerprint("rsa1024"));

    // Old PEM format: size from OpenSSL, fingerprint from the .pub file.
    QVERIFY(make("rsapem", {"-t", "rsa", "-b", "3072", "-m", "PEM", "-N", ""}));
    QVERIFY(read("rsapem").contains("BEGIN RSA PRIVATE KEY"));
    info = credaudit::inspectKey(read("rsapem"), read("rsapem.pub"));
    QCOMPARE(info.type, QStringLiteral("RSA"));
    QCOMPARE(info.bits, 3072);
    QCOMPARE(info.protection, credaudit::KeyInfo::Protection::None);
    QCOMPARE(info.fingerprint, keygenFingerprint("rsapem"));
    QVERIFY(make("rsapempass", {"-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "secret phrase"}));
    info = credaudit::inspectKey(read("rsapempass"));
    QCOMPARE(info.protection, credaudit::KeyInfo::Protection::Passphrase);
    QVERIFY(info.fingerprint.isEmpty()); // no .pub given, encrypted: unknown, not guessed

    if (make("dsa", {"-t", "dsa", "-N", ""})) { // recent OpenSSH no longer makes them
        info = credaudit::inspectKey(read("dsa"));
        QCOMPARE(info.type, QStringLiteral("DSA"));
    }

    QVERIFY(!credaudit::inspectKey("PuTTY-User-Key-File-3: ssh-ed25519\n").readable);
    QVERIFY(!credaudit::inspectKey("garbage").readable);
    QVERIFY(!credaudit::inspectKey("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n").readable);

    // --- The audit of an archive with one of each problem -------------------
    const auto connection = [](const QString &id, const QByteArray &password) {
        Connection c;
        c.id = id;
        c.name = id;
        c.host = id + ".example";
        c.user = "root";
        c.auth = AuthType::Password;
        c.password = password;
        c.passwordChanged = QDateTime::currentDateTimeUtc();
        return c;
    };
    QList<Connection> list;
    list << connection("short", "abc");
    list << connection("twinA", "Tr0ub4dor&3xyz!") << connection("twinB", "Tr0ub4dor&3xyz!");
    Connection old = connection("old", "Unique-Pass-2024!");
    old.passwordChanged = QDateTime::currentDateTimeUtc().addDays(-500);
    list << old;
    list << connection("undated", "Another-Pass-99!");
    list.last().passwordChanged = QDateTime();
    Connection missing = connection("missingkey", QByteArray());
    missing.auth = AuthType::KeyFile;
    missing.keyPath = dir.filePath("does-not-exist");
    list << missing;
    Connection bare = missing;
    bare.id = bare.name = "barekey";
    bare.keyPath = dir.filePath("ed");
    list << bare;
    Connection bare2 = bare;
    bare2.id = bare2.name = "barekey2";
    list << bare2;
    Connection weakKey = missing;
    weakKey.id = weakKey.name = "weakkey";
    weakKey.keyPath.clear();
    weakKey.privateKey = read("rsa1024");
    weakKey.keyName = "rsa1024";
    list << weakKey;
    Connection agent = connection("agent", "Leftover-Pass-1!");
    agent.auth = AuthType::Agent;
    list << agent;
    Connection fine = missing;
    fine.id = fine.name = "fine";
    fine.keyPath = dir.filePath("edpass");
    list << fine;

    ConnectionStore store;
    for (const Connection &c : std::as_const(list)) {
        Node node;
        node.kind = Node::Kind::Host;
        node.id = c.id;
        node.name = c.name;
        node.conn = c;
        store.root.children.append(node);
    }
    const credaudit::Report report = credaudit::audit(store);
    QCOMPARE(report.connections, list.size());
    QCOMPARE(report.passwordsWithoutDate, 1);
    const auto has = [&](const QString &id, credaudit::Severity severity, const QString &words) {
        for (const credaudit::Finding &f : report.findings) {
            if (f.connectionId == id && f.severity == severity && f.problem.contains(words))
                return true;
        }
        return false;
    };
    QVERIFY(has("short", credaudit::Severity::Danger, "corta"));
    QVERIFY(has("twinA", credaudit::Severity::Warning, "twinB"));
    QVERIFY(has("twinB", credaudit::Severity::Warning, "twinA"));
    QVERIFY(has("old", credaudit::Severity::Warning, "giorni"));
    QVERIFY(has("missingkey", credaudit::Severity::Danger, "non esiste"));
    QVERIFY(has("barekey", credaudit::Severity::Warning, "senza passphrase"));
    QVERIFY(!has("barekey2", credaudit::Severity::Warning, "senza passphrase")); // said once per key
    QVERIFY(has("weakkey", credaudit::Severity::Danger, "1024"));
    QVERIFY(has("agent", credaudit::Severity::Info, "non usata"));
    for (const credaudit::Finding &f : report.findings)
        QVERIFY2(f.connectionId != "fine" && f.connectionId != "undated", qPrintable(f.problem));
    // Shared key: listed once, with both connections, and noted.
    int edEntries = 0;
    for (const credaudit::KeyEntry &key : report.keys) {
        if (key.info.fingerprint == keygenFingerprint("ed")) {
            ++edEntries;
            QCOMPARE(key.connectionIds, (QStringList{"barekey", "barekey2"}));
        }
    }
    QCOMPARE(edEntries, 1);
    QVERIFY(std::any_of(report.findings.cbegin(), report.findings.cend(), [](const credaudit::Finding &f) {
        return f.connectionId.isEmpty() && f.problem.contains("2 connessioni");
    }));
    // Most severe first, and no secret anywhere in the report.
    QCOMPARE(report.findings.first().severity, credaudit::Severity::Danger);
    for (const credaudit::Finding &f : report.findings) {
        for (const char *secret : {"abc", "Tr0ub4dor", "Unique-Pass", "Leftover-Pass"}) {
            QVERIFY(!f.problem.contains(QLatin1String(secret)) || QLatin1String(secret) == QLatin1String("abc"));
            QVERIFY(!f.advice.contains(QLatin1String(secret)));
        }
    }
}

void CoreTest::sessionRestoreRecord()
{
    using sessionrestore::Entry;
    const QList<Entry> entries{{"id-a", "sshm-web"}, {"id-b", ""}, {"id-b", ""}};
    const QString encoded = sessionrestore::encode(entries);
    // Only ids and tmux names: nothing else goes into the settings.
    QVERIFY(!encoded.contains("host") && !encoded.contains("user"));
    QCOMPARE(sessionrestore::decode(encoded), entries); // two windows on id-b stay two

    QVERIFY(sessionrestore::decode(QString()).isEmpty());
    QVERIFY(sessionrestore::decode("not json").isEmpty());
    QVERIFY(sessionrestore::decode(R"({"id":"x"})").isEmpty());
    QCOMPARE(sessionrestore::decode(R"([{"id":" x "},{"tmux":"t"},42,{"id":""},{"id":"y","tmux":"s"}])"),
             (QList<Entry>{{"x", ""}, {"y", "s"}}));

    QList<Entry> many;
    for (int i = 0; i < 100; ++i)
        many.append({QString::number(i), QString()});
    QCOMPARE(sessionrestore::decode(sessionrestore::encode(many)).size(), 64);

    // Through the (temporary) settings file.
    sessionrestore::save(entries);
    QCOMPARE(sessionrestore::load(), entries);
    sessionrestore::save({});
    QVERIFY(sessionrestore::load().isEmpty());
    QVERIFY(!QSettings().contains("sessions/lastOpen"));

    QVERIFY(sessionrestore::offerEnabled()); // on by default
    sessionrestore::setOfferEnabled(false);
    QVERIFY(!sessionrestore::offerEnabled());
    sessionrestore::setOfferEnabled(true);
}

QTEST_GUILESS_MAIN(CoreTest)
#include "test_core.moc"
