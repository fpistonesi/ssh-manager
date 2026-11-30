// Session logging through a real SessionView: QTermWidget, the pseudo
// terminal and a local shell, as in the application.
//
// Settings go to an .ini file in a temporary folder, so the user's SSH
// Manager settings are never touched.

#include "localshells.h"
#include "sessionlog.h"
#include "sessionview.h"

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <qtermwidget.h>

class SessionTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void cleanupTestCase();
    void logsWholeSession();
    void startAndStopByHand();
    void saveOutput();
    void localShellsRun_data();
    void localShellsRun();

private:
    SshPlan shellPlan(const QString &command) const;
    static QString readAll(const QString &path);
    static bool waitFor(const std::function<bool()> &condition, int ms = 15000);

    QTemporaryDir dir_;
};

void SessionTest::initTestCase()
{
    QVERIFY(dir_.isValid());
    QCoreApplication::setOrganizationName(QStringLiteral("sshmanager-test"));
    QCoreApplication::setApplicationName(QStringLiteral("sshmanager-test"));
    // An .ini file in the temporary folder: nothing in the registry or ~/.config.
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, dir_.path());
    QSettings().clear();
    SessionLog::setFolder(dir_.filePath(QStringLiteral("logs")));
    SessionLog::setLogAllSessions(false);
}

void SessionTest::cleanupTestCase()
{
    QSettings().clear();
}

// A local shell that runs `command`, like the app's local terminal.
SshPlan SessionTest::shellPlan(const QString &command) const
{
    SshPlan plan;
    plan.valid = true;
#ifdef _WIN32
    plan.program = qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe"));
    plan.args = {QStringLiteral("/c"), command};
#else
    plan.program = QStringLiteral("/bin/sh");
    plan.args = {QStringLiteral("-c"), command};
#endif
    return plan;
}

QString SessionTest::readAll(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text))
        return QString();
    return QString::fromUtf8(file.readAll());
}

bool SessionTest::waitFor(const std::function<bool()> &condition, int ms)
{
    QElapsedTimer timer;
    timer.start();
    while (!condition()) {
        if (timer.elapsed() > ms)
            return false;
        QTest::qWait(50);
    }
    return true;
}

// Per-connection option: the log starts with the session and is closed with
// the end reason when the program exits.
void SessionTest::logsWholeSession()
{
    Connection connection;
    connection.id = QStringLiteral("t1");
    connection.name = QStringLiteral("Test log");
    connection.local = true;
    connection.logSession = true;

    SessionView view(connection, shellPlan(QStringLiteral("echo first-line&& echo second-line")));
    view.resize(800, 400);
    view.show();
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.start();
    QVERIFY(view.isLogging());
    const QString path = view.logPath();
    QVERIFY(path.startsWith(dir_.filePath(QStringLiteral("logs"))));
    QVERIFY(path.endsWith(QStringLiteral("_Test_log.log")));

    QVERIFY2(waitFor([&] { return ended.count() > 0; }), "the shell did not exit");
    QVERIFY(!view.isLogging());

    const QString text = readAll(path);
    QVERIFY2(text.startsWith(QStringLiteral("# SSH Manager — Test log")), qPrintable(text));
    static const QRegularExpression first(
        QStringLiteral("\\n\\[\\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d:\\d\\d\\] first-line\\n"));
    QVERIFY2(first.match(text).hasMatch(), qPrintable(text));
    QVERIFY2(text.contains(QStringLiteral("] second-line\n")), qPrintable(text));
    QVERIFY2(text.contains(QStringLiteral("\n# Fine:")), qPrintable(text));
    QVERIFY2(!text.contains(QChar(0x1b)), "escape sequences in the log");
}

// "Log to file" from the menu or the ribbon: startLog() / stopLog().
void SessionTest::startAndStopByHand()
{
    Connection connection;
    connection.id = QStringLiteral("t2");
    connection.name = QStringLiteral("Manual");
    connection.local = true;

#ifdef _WIN32
    const QString command = QStringLiteral("echo before&& ping -n 3 127.0.0.1 >nul&& echo after");
#else
    const QString command = QStringLiteral("echo before; sleep 2; echo after");
#endif
    SessionView view(connection, shellPlan(command));
    view.resize(800, 400);
    view.show();
    QSignalSpy changed(&view, &SessionView::loggingChanged);
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.start();
    QVERIFY(!view.isLogging());

    // "before" is printed right away; start logging during the pause.
    QTest::qWait(800);
    QVERIFY(ended.isEmpty());
    QString error;
    QVERIFY2(view.startLog(&error), qPrintable(error));
    QCOMPARE(changed.count(), 1);
    const QString path = view.logPath();

    QVERIFY(waitFor([&] { return ended.count() > 0; }));
    const QString text = readAll(path);
    QVERIFY2(text.contains(QStringLiteral("] after\n")), qPrintable(text));
    QVERIFY2(!text.contains(QStringLiteral("] before\n")), qPrintable(text));

    // Stopping twice or after the end is harmless.
    view.stopLog();
    QVERIFY(!view.isLogging());
    QVERIFY(!view.startLog(&error)); // the session has ended
}

void SessionTest::saveOutput()
{
    Connection connection;
    connection.id = QStringLiteral("t3");
    connection.name = QStringLiteral("Save");
    connection.local = true;

    SessionView view(connection, shellPlan(QStringLiteral("echo saved-output-marker")));
    view.resize(800, 400);
    view.show();
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.start();
    QVERIFY(waitFor([&] { return ended.count() > 0; }));

    const QString path = dir_.filePath(QStringLiteral("saved.txt"));
    QString error;
    QVERIFY2(view.saveOutput(path, &error), qPrintable(error));
    QVERIFY(readAll(path).contains(QStringLiteral("saved-output-marker")));
}

// Each detected shell starts in the terminal with its own arguments; a
// command is appended so that it exits by itself.
void SessionTest::localShellsRun_data()
{
    QTest::addColumn<QString>("shellId");
    QTest::addColumn<QStringList>("extra");
    bool any = false;
    for (const localshells::Shell &shell : localshells::available()) {
        QStringList extra;
#ifdef _WIN32
        if (shell.id == QLatin1String("cmd"))
            extra = {QStringLiteral("/c"), QStringLiteral("echo shell-ok")};
        else if (shell.id == QLatin1String("powershell") || shell.id == QLatin1String("pwsh"))
            extra = {QStringLiteral("-Command"), QStringLiteral("Write-Output shell-ok")};
        else if (shell.id.startsWith(QLatin1String("wsl:")))
            extra = {QStringLiteral("-e"), QStringLiteral("echo"), QStringLiteral("shell-ok")};
        else if (shell.id == QLatin1String("gitbash"))
            extra = {QStringLiteral("-c"), QStringLiteral("echo shell-ok")};
#else
        extra = {QStringLiteral("-c"), QStringLiteral("echo shell-ok")};
#endif
        if (extra.isEmpty())
            continue;
        QTest::newRow(qPrintable(shell.id)) << shell.id << extra;
        any = true;
    }
    if (!any)
        QTest::newRow("none") << QString() << QStringList();
}

void SessionTest::localShellsRun()
{
    QFETCH(QString, shellId);
    QFETCH(QStringList, extra);
    if (shellId.isEmpty())
        QSKIP("no shells detected");
    const localshells::Shell shell = localshells::find(shellId);

    Connection connection;
    connection.id = shellId;
    connection.name = shell.name;
    connection.local = true;
    connection.logSession = true;
    SshPlan plan;
    plan.valid = true;
    plan.program = shell.program;
    plan.args = shell.args;
#ifdef _WIN32
    // "-i" (interactive) does not mix with "-c" for Git Bash.
    if (shellId == QLatin1String("gitbash"))
        plan.args.removeAll(QStringLiteral("-i"));
#endif
    plan.args += extra;

    SessionView view(connection, plan);
    view.resize(800, 400);
    view.show();
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.start();
    const QString path = view.logPath();
    QVERIFY2(waitFor([&] { return ended.count() > 0; }, 30000), "the shell did not exit");
    const QString text = readAll(path);
    QVERIFY2(text.contains(QStringLiteral("] shell-ok\n")), qPrintable(text));
}

QTEST_MAIN(SessionTest)
#include "test_session.moc"
