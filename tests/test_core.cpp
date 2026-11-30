// Second factor, askpass helper and session log tests.
//
// The integration tests run the real executable in askpass mode, the way
// OpenSSH does; its path comes from SSHMANAGER_EXE (set by CMake).

#include "askpass.h"
#include "sessionlog.h"
#include "totp.h"

#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QtTest>

class CoreTest : public QObject {
    Q_OBJECT

private slots:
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

private:
    QString runHelper(const QString &askpassFile, const QString &prompt, int *exitCode = nullptr);
};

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

QTEST_GUILESS_MAIN(CoreTest)
#include "test_core.moc"
