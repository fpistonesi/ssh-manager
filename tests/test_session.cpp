// Session logging through a real SessionView: QTermWidget, the pseudo
// terminal and a local shell, as in the application.
//
// Settings go to an .ini file in a temporary folder, so the user's SSH
// Manager settings are never touched.

#include "commandpalette.h"
#include "credaudit.h"
#include "detachedwindow.h"
#include "splithost.h"
#include "filetransferdialog.h"
#include "highlight.h"
#include "localshells.h"
#include "sessionlog.h"
#include "sessionview.h"
#include "sshcommand.h"

#include <QAction>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QTabWidget>
#include <QTreeWidget>
#include <QMdiArea>
#include <QVBoxLayout>
#include <QMdiSubWindow>
#include <QMessageBox>
#include <QProcess>
#include <QToolButton>
#include <QTableWidget>
#include <QTreeView>

#include <QApplication>
#include <QDir>
#include <QFile>
#include <QSettings>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <qtermwidget.h>

#include "macwindowchrome.h"
#include "settingsdialog.h"
#include <QActionGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QPushButton>
#include <QDockWidget>
#include <QMainWindow>
#include <QTabBar>

#ifdef _WIN32
#include "windowchrome.h"
#include <QTextEdit>
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <windowsx.h>
#endif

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
    void filesPanelAgainstServer();
    void tmuxAgainstServer();
    void followAgainstServer();
    void detachAndReattach();
    void splitPanes();
    void shortcutsInTerminal_data();
    void shortcutsInTerminal();
    void paletteUnavailableCommands();
    void monitorAgainstServer();
    void highlightInTerminal();
    void credentialAuditDialog();
    void reconnectCountdown();
    void networkDropAgainstServer();
    void windowChrome();
    void altGrCharacters();
    void macWindowChrome();
    void shellKeys();
    void settingsDialog();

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

// Optional: the Files panel against a disposable sshd (SSHM_E2E_PORT,
// SSHM_E2E_USER, SSHM_E2E_PASSWORD on 127.0.0.1, with a "sample.txt"
// containing "hello-sftp" in the user's home). Lists the home folder and
// receives the file with a double click.
void SessionTest::filesPanelAgainstServer()
{
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    if (port <= 0)
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER and SSHM_E2E_PASSWORD to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());
    const QString receive = dir_.filePath(QStringLiteral("received"));
    QVERIFY(QDir().mkpath(receive));
    QSettings().setValue(QStringLiteral("transfer/panelReceiveDir"), receive);

    Connection connection;
    connection.id = QStringLiteral("files");
    connection.name = QStringLiteral("files");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;

    SftpPlan plan = buildSftpPlan(connection, {}, runtime.path());
    QVERIFY2(plan.valid, qPrintable(plan.error));
    // A temporary known_hosts: the test server never lands in the user's one.
    for (QString &arg : plan.args) {
        if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
            arg = QStringLiteral("UserKnownHostsFile=") + runtime.filePath(QStringLiteral("known_hosts"));
        else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
            arg = QStringLiteral("StrictHostKeyChecking=accept-new");
    }
    for (QString &entry : plan.environment) {
        if (entry.startsWith(QLatin1String("SSH_ASKPASS=")))
            entry = QStringLiteral("SSH_ASKPASS=") + QStringLiteral(SSHMANAGER_EXE);
    }
    connection.clearSensitive();

    FileTransferDialog panel(connection, plan, nullptr, FileTransferDialog::Layout::Panel);
    panel.resize(500, 500);
    panel.show();

    // The remote view is the visible tree; wait for the home listing.
    QTreeView *remote = nullptr;
    QModelIndex sample;
    const bool listed = waitFor([&] {
        for (QTreeView *view : panel.findChildren<QTreeView *>()) {
            if (!view->isVisible())
                continue;
            for (int row = 0; row < view->model()->rowCount(); ++row) {
                const QModelIndex index = view->model()->index(row, 0);
                if (index.data().toString() == QLatin1String("sample.txt")) {
                    remote = view;
                    sample = index;
                    return true;
                }
            }
        }
        return false;
    }, 30000);
    QVERIFY2(listed, "the remote home was not listed");

    // The view's double click signal, as a real double click emits it.
    emit remote->doubleClicked(sample);
    const QString received = QDir(receive).filePath(QStringLiteral("sample.txt"));
    const bool done = waitFor([&] { return QFileInfo(received).size() > 0 && !panel.hasTransfers(); },
                              30000);
    if (!done) {
        // What the queue says, to tell a missed click from a failed transfer.
        QStringList rows;
        for (QTableWidget *table : panel.findChildren<QTableWidget *>()) {
            for (int row = 0; row < table->rowCount(); ++row) {
                QStringList cells;
                for (int column = 0; column < table->columnCount(); ++column)
                    cells << (table->item(row, column) ? table->item(row, column)->text() : QString());
                rows << cells.join(QStringLiteral(" | "));
            }
        }
        qInfo("receive dir: %s", qPrintable(QDir(receive).entryList(QDir::Files).join(QStringLiteral(", "))));
        qInfo("queue: %s", qPrintable(rows.join(QStringLiteral(" || "))));
        for (QLabel *label : panel.findChildren<QLabel *>())
            if (label->isVisible() && !label->text().isEmpty())
                qInfo("label: %s", qPrintable(label->text()));
    }
    QVERIFY2(done, "the file was not received");
    QCOMPARE(readAll(received).trimmed(), QStringLiteral("hello-sftp"));

    // Optional picture of the connected panel, for a visual check.
    const QString snapshot = qEnvironmentVariable("SSHM_SNAPSHOT_DIR");
    if (!snapshot.isEmpty()) {
        QTest::qWait(300);
        panel.grab().save(QDir(snapshot).filePath(QStringLiteral("files-panel.png")));
    }
}

// Optional, against a disposable sshd with tmux (same variables as above):
// a second window with the same tmux name reattaches to the session left by
// the first one, the startup command runs once, and the kill command ends it.
void SessionTest::tmuxAgainstServer()
{
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    if (port <= 0 || !qEnvironmentVariableIsSet("SSHM_E2E_TMUX"))
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER, SSHM_E2E_PASSWORD and SSHM_E2E_TMUX to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());
    const QString knownHosts = runtime.filePath(QStringLiteral("known_hosts"));

    Connection connection;
    connection.id = QStringLiteral("tmux");
    connection.name = QStringLiteral("tmux e2e");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;
    connection.useTmux = true;
    connection.tmuxSession = QStringLiteral("sshm-e2e");
    connection.startupCommand = QStringLiteral("echo created >> /tmp/sshm-count");

    // The app's plans, with a temporary known_hosts and the real helper.
    const auto adjust = [&](SshPlan plan) {
        for (QString &arg : plan.args) {
            if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
                arg = QStringLiteral("UserKnownHostsFile=") + knownHosts;
            else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
                arg = QStringLiteral("StrictHostKeyChecking=accept-new");
        }
        for (QString &entry : plan.environment) {
            if (entry.startsWith(QLatin1String("SSH_ASKPASS=")))
                entry = QStringLiteral("SSH_ASKPASS=") + QStringLiteral(SSHMANAGER_EXE);
        }
        return plan;
    };
    const auto remote = [&](const QString &command) {
        SshPlan plan = adjust(buildCommandPlan(connection, {}, runtime.path()));
        QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
        for (const QString &entry : std::as_const(plan.environment)) {
            const int equals = entry.indexOf(QLatin1Char('='));
            environment.insert(entry.left(equals), entry.mid(equals + 1));
        }
        QProcess ssh;
        ssh.setProcessEnvironment(environment);
        ssh.start(plan.program, plan.args << command);
        ssh.waitForFinished(30000);
        for (const QString &file : std::as_const(plan.temporaryFiles))
            QFile::remove(file);
        const QString err = QString::fromUtf8(ssh.readAllStandardError()).trimmed();
        if (ssh.exitCode() != 0 && !err.isEmpty())
            qInfo("ssh: %s", qPrintable(err.left(400)));
        return QString::fromUtf8(ssh.readAllStandardOutput()).trimmed();
    };
    QCOMPARE(remote(QStringLiteral("echo control-ok")), QStringLiteral("control-ok"));
    remote(QStringLiteral("rm -f /tmp/sshm-count; tmux kill-server 2>/dev/null; true"));

    for (int window = 0; window < 2; ++window) {
        auto *view = new SessionView(connection, adjust(buildSshPlan(connection, {}, runtime.path())));
        view->resize(800, 400);
        view->show();
        view->start();
        // Wait until the tmux session exists on the server, then close the
        // window: ssh ends, tmux keeps running (detached).
        const bool created = waitFor([&] {
            return remote(QStringLiteral("tmux has-session -t sshm-e2e 2>/dev/null && echo yes"))
                   == QLatin1String("yes");
        }, 30000);
        if (!created) {
            const QString screen = runtime.filePath(QStringLiteral("screen.txt"));
            QString ignored;
            view->saveOutput(screen, &ignored);
            qInfo("terminal: %s", qPrintable(readAll(screen).simplified().left(1500)));
            qInfo("args: %s", qPrintable(view->plan().args.join(QStringLiteral(" | ")).right(600)));
        }
        QVERIFY2(created, "tmux session not created");
        QTest::qWait(500);
        delete view;
        QTest::qWait(500);
    }
    QCOMPARE(remote(QStringLiteral("tmux list-sessions -F '#S'")), QStringLiteral("sshm-e2e"));
    QCOMPARE(remote(QStringLiteral("wc -l < /tmp/sshm-count")), QStringLiteral("1"));

    remote(tmux::killCommand(connection.tmuxSession));
    QCOMPARE(remote(QStringLiteral("tmux has-session -t sshm-e2e 2>/dev/null && echo yes || echo no")),
             QStringLiteral("no"));
    connection.clearSensitive();
}

// "Follow the terminal folder" against a real server whose login shell is
// bash: the hook goes through ssh's quoting, the shell reports its folder
// after cd, and the Files panel lists it. A folder SFTP cannot read only
// shows in the status line.
void SessionTest::followAgainstServer()
{
#ifndef SSHMANAGER_QTW_WORKING_URL
    QSKIP("qtermwidget without patch 0004");
#else
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    if (port <= 0 || !qEnvironmentVariableIsSet("SSHM_E2E_FOLLOW"))
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER, SSHM_E2E_PASSWORD and SSHM_E2E_FOLLOW (bash) to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());
    const QString knownHosts = runtime.filePath(QStringLiteral("known_hosts"));
    QSettings().setValue(QStringLiteral("transfer/followTerminal"), true);

    Connection connection;
    connection.id = QStringLiteral("follow");
    connection.name = QStringLiteral("follow e2e");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;
    connection.followDirectory = true;
    // Quotes, '#', '?' and a space: both quoting levels and the URL encoding.
    const QString odd = QStringLiteral("/tmp/sshm f#?");
    connection.startupCommand =
        QStringLiteral("mkdir -p '/tmp/sshm f#?' /tmp/sshm-noread && touch '/tmp/sshm f#?/marker.txt' "
                       "&& chmod 311 /tmp/sshm-noread");

    const auto adjustArgs = [&](QStringList &args, QStringList &environment) {
        for (QString &arg : args) {
            if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
                arg = QStringLiteral("UserKnownHostsFile=") + knownHosts;
            else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
                arg = QStringLiteral("StrictHostKeyChecking=accept-new");
        }
        for (QString &entry : environment) {
            if (entry.startsWith(QLatin1String("SSH_ASKPASS=")))
                entry = QStringLiteral("SSH_ASKPASS=") + QStringLiteral(SSHMANAGER_EXE);
        }
    };
    SshPlan plan = buildSshPlan(connection, {}, runtime.path());
    adjustArgs(plan.args, plan.environment);
    SftpPlan sftp = buildSftpPlan(connection, {}, runtime.path());
    adjustArgs(sftp.args, sftp.environment);

    SessionView view(connection, plan);
    view.resize(800, 400);
    view.show();
    FileTransferDialog panel(connection, sftp, nullptr, FileTransferDialog::Layout::Panel);
    panel.resize(500, 500);
    panel.show();
    connect(&view, &SessionView::remoteDirectoryChanged, &panel,
            [&panel](SessionView *, const QString &path) { panel.followDirectory(path); });
    QStringList reported;
    connect(&view, &SessionView::remoteDirectoryChanged, this,
            [&reported](SessionView *, const QString &path) { reported << path; });
    // A warning box would block the test: close it and remember it.
    int boxes = 0;
    QTimer boxCloser;
    connect(&boxCloser, &QTimer::timeout, this, [&boxes] {
        for (QWidget *widget : QApplication::topLevelWidgets()) {
            if (auto *box = qobject_cast<QMessageBox *>(widget); box && box->isVisible()) {
                ++boxes;
                box->reject();
            }
        }
    });
    boxCloser.start(200);
    view.start();

    const auto listed = [&](const QString &name) {
        for (QTreeView *tree : panel.findChildren<QTreeView *>()) {
            if (!tree->isVisible())
                continue;
            for (int row = 0; row < tree->model()->rowCount(); ++row) {
                if (tree->model()->index(row, 0).data().toString() == name)
                    return true;
            }
        }
        return false;
    };
    const auto dump = [&] {
        const QString screen = runtime.filePath(QStringLiteral("screen.txt"));
        QString ignored;
        view.saveOutput(screen, &ignored);
        qInfo("terminal: %s", qPrintable(readAll(screen).simplified().right(1500)));
        qInfo("reported: %s", qPrintable(reported.join(QStringLiteral(" | "))));
    };

    // The first prompt reports the home folder.
    if (!waitFor([&] { return !view.remoteDirectory().isEmpty(); }, 30000))
        dump();
    QVERIFY2(view.remoteDirectory().startsWith(QLatin1Char('/')), "no folder reported");

    view.sendText(QStringLiteral("cd '/tmp/sshm f#?'\r"));
    if (!waitFor([&] { return view.remoteDirectory() == odd && listed(QStringLiteral("marker.txt")); },
                 20000))
        dump();
    QCOMPARE(view.remoteDirectory(), odd);
    QVERIFY2(listed(QStringLiteral("marker.txt")), "the panel did not follow");

    // Readable by the shell (x) but not listable (no r): no dialog.
    view.sendText(QStringLiteral("cd /tmp/sshm-noread\r"));
    QVERIFY(waitFor([&] { return view.remoteDirectory() == QLatin1String("/tmp/sshm-noread"); }, 20000));
    QTest::qWait(2000);
    QCOMPARE(boxes, 0);

    // Off: the panel stays where it is.
    for (QToolButton *button : panel.findChildren<QToolButton *>()) {
        if (button->isCheckable())
            button->setChecked(false);
    }
    view.sendText(QStringLiteral("cd /\r"));
    QVERIFY(waitFor([&] { return view.remoteDirectory() == QLatin1String("/"); }, 20000));
    QTest::qWait(1500);
    QVERIFY(!listed(QStringLiteral("etc")));

    view.sendText(QStringLiteral("rm -rf '/tmp/sshm f#?' /tmp/sshm-noread; exit\r"));
    QTest::qWait(1000);

    // Inside tmux (3.3+): the first window and one opened later.
    if (qEnvironmentVariableIsSet("SSHM_E2E_TMUX")) {
        Connection inTmux = connection;
        inTmux.startupCommand.clear();
        inTmux.useTmux = true;
        inTmux.tmuxSession = QStringLiteral("sshm-follow");
        SshPlan tmuxPlan = buildSshPlan(inTmux, {}, runtime.path());
        adjustArgs(tmuxPlan.args, tmuxPlan.environment);
        SessionView tmuxView(inTmux, tmuxPlan);
        tmuxView.resize(800, 400);
        tmuxView.show();
        tmuxView.start();
        const auto dumpTmux = [&] {
            const QString screen = runtime.filePath(QStringLiteral("tmux.txt"));
            QString ignored;
            tmuxView.saveOutput(screen, &ignored);
            qInfo("tmux terminal: %s", qPrintable(readAll(screen).simplified().right(1500)));
        };
        if (!waitFor([&] { return !tmuxView.remoteDirectory().isEmpty(); }, 30000))
            dumpTmux();
        QVERIFY2(!tmuxView.remoteDirectory().isEmpty(), "no folder reported inside tmux");
        tmuxView.sendText(QStringLiteral("cd /tmp\r"));
        if (!waitFor([&] { return tmuxView.remoteDirectory() == QLatin1String("/tmp"); }, 20000))
            dumpTmux();
        QCOMPARE(tmuxView.remoteDirectory(), QStringLiteral("/tmp"));
        // Ctrl+B c: a new tmux window, then cd there.
        tmuxView.sendText(QString(QChar(0x02)) + QStringLiteral("c"));
        QTest::qWait(1500);
        tmuxView.sendText(QStringLiteral("cd /var\r"));
        if (!waitFor([&] { return tmuxView.remoteDirectory() == QLatin1String("/var"); }, 20000))
            dumpTmux();
        QCOMPARE(tmuxView.remoteDirectory(), QStringLiteral("/var"));
        tmuxView.sendText(QStringLiteral("tmux kill-session\r"));
        QTest::qWait(1000);
    }
    connection.clearSensitive();
#endif
}

// Detach and reattach, as MainWindow does them: the same shell process keeps
// running and answering; closing the detached window ends the session.
void SessionTest::detachAndReattach()
{
    Connection connection;
    connection.id = QStringLiteral("detach");
    connection.name = QStringLiteral("detach");
    connection.local = true;
    SshPlan plan;
    plan.valid = true;
#ifdef _WIN32
    plan.program = qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe"));
    plan.args = {QStringLiteral("/k"), QStringLiteral("echo ready")};
#else
    plan.program = QStringLiteral("/bin/sh");
    plan.args = {QStringLiteral("-i")};
#endif

    QMdiArea area;
    area.resize(900, 500);
    area.show();
    auto *session = new SessionView(connection, plan);
    QMdiSubWindow *sub = area.addSubWindow(session);
    sub->setAttribute(Qt::WA_DeleteOnClose);
    sub->show();
    session->start();
    QPointer<SessionView> guard(session);

    const QString screen = dir_.filePath(QStringLiteral("detach.txt"));
    const auto shows = [&](const QString &text) {
        return waitFor([&] {
            QString ignored;
            return guard && guard->saveOutput(screen, &ignored)
                   && readAll(screen).contains(text);
        });
    };
    // The shell prints "<marker>-ok", which the typed line does not contain:
    // only a living shell can produce it.
    const auto echo = [&](const QString &marker) {
#ifdef _WIN32
        guard->sendText(QStringLiteral("echo ") + marker + QStringLiteral("-%COMSPEC:~0,0%ok\r"));
#else
        guard->sendText(QStringLiteral("echo ") + marker + QStringLiteral("-$(printf ok)\r"));
#endif
        return shows(marker + QStringLiteral("-ok"));
    };
    QVERIFY(waitFor([&] { return session->terminal()->getShellPID() > 0; }));
    const int pid = session->terminal()->getShellPID();
    QVERIFY(echo(QStringLiteral("before-move")));

    // Detach.
    sub->setWidget(nullptr);
    sub->close();
    auto *window = new DetachedWindow(session);
    window->resize(700, 400);
    window->show();
    QTest::qWait(300);
    QVERIFY(guard);
    QVERIFY(session->isDetached());
    QCOMPARE(window->session(), session);
    QVERIFY(area.subWindowList().isEmpty());
    QCOMPARE(session->terminal()->getShellPID(), pid);
    QVERIFY2(echo(QStringLiteral("after-detach")), "the detached terminal does not answer");

    // Reattach.
    QCOMPARE(window->takeSession(), session);
    window->hide();
    window->deleteLater();
    QTest::qWait(300);
    QVERIFY(guard);
    QVERIFY(!session->isDetached());
    sub = area.addSubWindow(session);
    sub->setAttribute(Qt::WA_DeleteOnClose);
    sub->show();
    session->show();
    QCOMPARE(session->terminal()->getShellPID(), pid);
    QVERIFY2(echo(QStringLiteral("after-reattach")), "the reattached terminal does not answer");

    // Detach again; closing the window ends the session.
    sub->setWidget(nullptr);
    sub->close();
    window = new DetachedWindow(session);
    window->show();
    QTest::qWait(200);
    window->close();
    QVERIFY(waitFor([&] { return guard.isNull(); }, 5000));
}

// Split windows, as MainWindow builds them: panes side by side and below,
// every shell answering, a pane closed (its splitter collapses), a pane
// replaced (Reconnect), back to a single session, the whole window closed.
void SessionTest::splitPanes()
{
    Connection connection;
    connection.id = QStringLiteral("split");
    connection.name = QStringLiteral("split");
    connection.local = true;
    SshPlan plan;
    plan.valid = true;
#ifdef _WIN32
    plan.program = qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe"));
    plan.args = {QStringLiteral("/k"), QStringLiteral("echo ready")};
#else
    plan.program = QStringLiteral("/bin/sh");
    plan.args = {QStringLiteral("-i")};
#endif
    const auto newSession = [&] {
        auto *session = new SessionView(connection, plan);
        session->start();
        return session;
    };
    const QString screen = dir_.filePath(QStringLiteral("split.txt"));
    // Prints "<marker>-ok", which the typed line does not contain.
    const auto answers = [&](SessionView *session, const QString &marker) {
#ifdef _WIN32
        session->sendText(QStringLiteral("echo ") + marker + QStringLiteral("-%COMSPEC:~0,0%ok\r"));
#else
        session->sendText(QStringLiteral("echo ") + marker + QStringLiteral("-$(printf ok)\r"));
#endif
        return waitFor([&] {
            QString ignored;
            return session->saveOutput(screen, &ignored)
                   && readAll(screen).contains(marker + QStringLiteral("-ok"));
        });
    };
    const auto at = [](QWidget *widget, QWidget *host) { return widget->mapTo(host, QPoint(0, 0)); };

    QMdiArea area;
    area.resize(1000, 600);
    area.show();
    SessionView *a = newSession();
    QMdiSubWindow *sub = area.addSubWindow(a);
    sub->setAttribute(Qt::WA_DeleteOnClose);
    sub->showMaximized();
    QVERIFY(waitFor([&] { return a->terminal()->getShellPID() > 0; }));
    const int pidA = a->terminal()->getShellPID();

    // A | B
    SessionView *b = newSession();
    sub->setWidget(nullptr);
    auto *host = new SplitHost(a);
    sub->setWidget(host);
    host->show();
    host->split(a, b, Qt::Horizontal);
    b->terminal()->setFocus(); // as MainWindow::splitSession does
    QTest::qWait(300);
    QCOMPARE(host->sessions().size(), 2);
    QCOMPARE(host->current(), b);
    QVERIFY(at(b, host).x() > at(a, host).x() + 100);
    QCOMPARE(at(b, host).y(), at(a, host).y());

    // A | (B over C)
    SessionView *c = newSession();
    host->split(b, c, Qt::Vertical);
    c->terminal()->setFocus();
    QTest::qWait(300);
    QCOMPARE(host->sessions().size(), 3);
    QVERIFY(at(c, host).y() > at(b, host).y() + 50);
    QCOMPARE(at(c, host).x(), at(b, host).x());
    QVERIFY(a->height() > c->height() + 50); // A keeps the full height
    QVERIFY2(answers(a, QStringLiteral("pane-a")), "pane A does not answer");
    QVERIFY2(answers(b, QStringLiteral("pane-b")), "pane B does not answer");
    QVERIFY2(answers(c, QStringLiteral("pane-c")), "pane C does not answer");
    host->setCurrent(a);
    QCOMPARE(host->current(), a);
    if (const QString snapshots = qEnvironmentVariable("SSHM_SNAPSHOT_DIR"); !snapshots.isEmpty()) {
        QTest::qWait(200);
        host->grab().save(QDir(snapshots).filePath(QStringLiteral("split.png")));
    }

    // B closes: C takes the whole right column.
    QPointer<SessionView> guardB(b);
    host->remove(b);
    b->close();
    b->deleteLater();
    QVERIFY(waitFor([&] { return guardB.isNull(); }));
    QTest::qWait(300);
    QCOMPARE(host->sessions().size(), 2);
    QVERIFY(at(c, host).x() > at(a, host).x() + 100);
    QVERIFY(qAbs(c->height() - a->height()) < 10);

    // Reconnect of C: D in its pane.
    SessionView *d = newSession();
    QPointer<SessionView> guardC(c);
    host->replace(c, d);
    c->close();
    c->deleteLater();
    QVERIFY(waitFor([&] { return guardC.isNull(); }));
    QTest::qWait(300);
    QVERIFY(host->contains(d));
    QVERIFY(at(d, host).x() > at(a, host).x() + 100);
    QVERIFY2(answers(d, QStringLiteral("pane-d")), "pane D does not answer");

    // D closes: A alone again, back in the window, same shell.
    QPointer<SessionView> guardD(d);
    host->remove(d);
    d->close();
    d->deleteLater();
    QCOMPARE(host->sessions().size(), 1);
    QCOMPARE(host->takeLast(), a);
    sub->setWidget(nullptr);
    host->deleteLater();
    sub->setWidget(a);
    a->show();
    QVERIFY(waitFor([&] { return guardD.isNull(); }));
    QCOMPARE(sub->widget(), a);
    QCOMPARE(a->terminal()->getShellPID(), pidA);
    QVERIFY2(answers(a, QStringLiteral("alone-again")), "pane A does not answer once alone");

    // Split again, then close the window: every pane's session ends.
    SessionView *e = newSession();
    sub->setWidget(nullptr);
    host = new SplitHost(a);
    sub->setWidget(host);
    host->show();
    host->split(a, e, Qt::Vertical);
    QPointer<SessionView> guardA(a);
    QPointer<SessionView> guardE(e);
    sub->close();
    QVERIFY(waitFor([&] { return guardA.isNull() && guardE.isNull(); }, 5000));
}

// With the focus in the terminal, which keys reach the window's shortcuts
// and which the shell. Reports every key; the policy is checked by the
// expectations in the table.
void SessionTest::shortcutsInTerminal_data()
{
    QTest::addColumn<QString>("keys");
    QTest::addColumn<bool>("toWindow"); // false: the terminal keeps it

    // The window's shortcuts as MainWindow sets them.
    QTest::newRow("Ctrl+K palette") << "Ctrl+K" << true;
    QTest::newRow("Ctrl+Shift+K palette") << "Ctrl+Shift+K" << true;
    QTest::newRow("Ctrl+Shift+W close") << "Ctrl+Shift+W" << true;
    QTest::newRow("Ctrl+Shift+L lock") << "Ctrl+Shift+L" << true;
    QTest::newRow("Ctrl+Shift+Q quit") << "Ctrl+Shift+Q" << true;
    QTest::newRow("Ctrl+Shift+U transfer") << "Ctrl+Shift+U" << true;
    QTest::newRow("Ctrl+Shift+D detach") << "Ctrl+Shift+D" << true;
    QTest::newRow("Ctrl+Shift+B broadcast") << "Ctrl+Shift+B" << true;
    QTest::newRow("Ctrl+Shift+N new") << "Ctrl+Shift+N" << true;
    QTest::newRow("Ctrl+Shift+T local") << "Ctrl+Shift+T" << true;
    QTest::newRow("Ctrl+Shift+S favorite") << "Ctrl+Shift+S" << true;
    QTest::newRow("Ctrl+Shift+E batch") << "Ctrl+Shift+E" << true;
    QTest::newRow("Alt+Shift+Right split") << "Alt+Shift+Right" << true;
    QTest::newRow("Alt+Shift+Down split") << "Alt+Shift+Down" << true;
    QTest::newRow("F11 full screen") << "F11" << true;
    QTest::newRow("Ctrl+PgUp previous") << "Ctrl+PgUp" << true;
    QTest::newRow("Ctrl+PgDown next") << "Ctrl+PgDown" << true;
    QTest::newRow("Ctrl+Return connect") << "Ctrl+Return" << true;
    // The shell's keys: Ctrl+W deletes a word, Ctrl+L clears, Ctrl+S/Ctrl+Q
    // flow control, Delete.
    QTest::newRow("Ctrl+W to the shell") << "Ctrl+W" << false;
    QTest::newRow("Ctrl+L to the shell") << "Ctrl+L" << false;
    QTest::newRow("Ctrl+S to the shell") << "Ctrl+S" << false;
    QTest::newRow("Ctrl+Q to the shell") << "Ctrl+Q" << false;
    QTest::newRow("Delete to the shell") << "Del" << false;
}

void SessionTest::shortcutsInTerminal()
{
    QFETCH(QString, keys);
    QFETCH(bool, toWindow);

    Connection connection;
    connection.id = QStringLiteral("keys");
    connection.name = QStringLiteral("keys");
    connection.local = true;
    SshPlan plan;
    plan.valid = true;
#ifdef _WIN32
    plan.program = qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe"));
    plan.args = {QStringLiteral("/k"), QStringLiteral("echo ready")};
#else
    plan.program = QStringLiteral("/bin/sh");
    plan.args = {QStringLiteral("-i")};
#endif
    QWidget window;
    auto *layout = new QVBoxLayout(&window);
    auto *session = new SessionView(connection, plan, &window);
    layout->addWidget(session);
    window.resize(700, 400);
    auto *action = new QAction(&window);
    action->setShortcut(QKeySequence(keys));
    window.addAction(action);
    QSignalSpy fired(action, &QAction::triggered);
    window.show();
    session->start();
    window.activateWindow();
    if (!QTest::qWaitForWindowActive(&window, 3000))
        QSKIP("the test window could not become active (another program has the focus)");
    QWidget *display = session->terminal()->focusProxy();
    QVERIFY(display);
    display->setFocus();
    QTest::qWait(200);

    const QKeySequence sequence(keys);
    const QKeyCombination combination = sequence[0];
    QTest::keyClick(display, combination.key(), combination.keyboardModifiers());
    QTest::qWait(100);
    QCOMPARE(fired.count() > 0, toWindow);

    // Ctrl+Shift+F (no window shortcut uses it) opens the terminal's search.
    if (QTest::currentDataTag() == QLatin1String("Ctrl+K palette")) {
        const auto searchVisible = [&] {
            for (QLineEdit *edit : session->terminal()->findChildren<QLineEdit *>()) {
                if (edit->isVisible())
                    return true;
            }
            return false;
        };
        QVERIFY(!searchVisible());
        display->setFocus();
        QTest::keyClick(display, Qt::Key_F, Qt::ControlModifier | Qt::ShiftModifier);
        QVERIFY2(waitFor(searchVisible, 2000), "Ctrl+Shift+F did not open the search bar");
    }
}

// The monitoring bar against a real server: values after two samples, then
// stopped with the session.
void SessionTest::monitorAgainstServer()
{
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    if (port <= 0)
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER and SSHM_E2E_PASSWORD to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());
    const QString knownHosts = runtime.filePath(QStringLiteral("known_hosts"));

    Connection connection;
    connection.id = QStringLiteral("monitor");
    connection.name = QStringLiteral("monitor e2e");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;
    const auto adjust = [&](SshPlan plan) {
        for (QString &arg : plan.args) {
            if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
                arg = QStringLiteral("UserKnownHostsFile=") + knownHosts;
            else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
                arg = QStringLiteral("StrictHostKeyChecking=accept-new");
        }
        for (QString &entry : plan.environment) {
            if (entry.startsWith(QLatin1String("SSH_ASKPASS=")))
                entry = QStringLiteral("SSH_ASKPASS=") + QStringLiteral(SSHMANAGER_EXE);
        }
        return plan;
    };
    SessionView view(connection, adjust(buildSshPlan(connection, {}, runtime.path())));
    view.resize(900, 450);
    view.show();
    view.start();
    // As MainWindow does: the monitor's own plan for the same connection.
    view.setMonitorPlan(adjust(buildCommandPlan(connection, {}, runtime.path())), 2);
    connection.clearSensitive();

    auto *bar = view.findChild<QLabel *>(QStringLiteral("sessionMonitor"));
    QVERIFY(bar);
    QVERIFY(bar->isVisible());
    const bool shown = waitFor([&] {
        static const QRegularExpression cpu(QStringLiteral("CPU \\d+%"));
        return cpu.match(bar->text()).hasMatch();
    }, 40000);
    qInfo("bar: %s", qPrintable(bar->text()));
    QVERIFY2(shown, "no CPU figure in the monitoring bar");
    for (const char *part : {"Carico", "RAM", "Disco /", "Rete", "Utenti"})
        QVERIFY2(bar->text().contains(QLatin1String(part)), part);
    if (const QString snapshots = qEnvironmentVariable("SSHM_SNAPSHOT_DIR"); !snapshots.isEmpty())
        view.grab().save(QDir(snapshots).filePath(QStringLiteral("monitor.png")));

    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.sendText(QStringLiteral("exit\r"));
    QVERIFY(waitFor([&] { return ended.count() > 0; }, 15000));
    QVERIFY2(bar->text().contains(QStringLiteral("fermo")), qPrintable(bar->text()));
}

// Keyword highlighting draws the matching text in the rule's colour (counted
// on the rendered terminal), and stops when the rules are removed.
void SessionTest::highlightInTerminal()
{
#ifndef SSHMANAGER_QTW_HIGHLIGHT
    QSKIP("qtermwidget without patch 0005");
#else
    Connection connection;
    connection.id = QStringLiteral("highlight");
    connection.name = QStringLiteral("highlight");
    connection.local = true;
    SessionView view(connection, shellPlan(QStringLiteral(
#ifdef _WIN32
                                     "echo plain words && echo MARKED words MARKED && pause >nul"
#else
                                     "echo plain words; echo MARKED words MARKED; sleep 30"
#endif
                                     )));
    view.resize(800, 300);
    view.show();
    view.start();
    QWidget *display = view.terminal()->focusProxy();
    QVERIFY(display);

    const QColor magenta(255, 0, 255);
    const auto magentaPixels = [&] {
        const QImage image = display->grab().toImage();
        int count = 0;
        for (int y = 0; y < image.height(); ++y) {
            for (int x = 0; x < image.width(); ++x) {
                const QColor c = image.pixelColor(x, y);
                if (c.red() > 200 && c.blue() > 200 && c.green() < 90)
                    ++count;
            }
        }
        return count;
    };
    QString ignored;
    const QString screen = dir_.filePath(QStringLiteral("highlight.txt"));
    QVERIFY(waitFor([&] {
        return view.saveOutput(screen, &ignored) && readAll(screen).contains(QStringLiteral("MARKED words"));
    }));
    QTest::qWait(300);
    QCOMPARE(magentaPixels(), 0); // nothing magenta without rules

    view.setHighlightRules({{QRegularExpression(QStringLiteral("\\bMARKED\\b")), magenta}});
    QVERIFY2(waitFor([&] { return magentaPixels() > 30; }, 3000), "the keyword is not coloured");
    const int coloured = magentaPixels();
    if (const QString snapshots = qEnvironmentVariable("SSHM_SNAPSHOT_DIR"); !snapshots.isEmpty())
        display->grab().save(QDir(snapshots).filePath(QStringLiteral("highlight.png")));

    // The text itself is unchanged (copy, search, logs).
    QVERIFY(view.saveOutput(screen, &ignored));
    QVERIFY(readAll(screen).contains(QStringLiteral("MARKED words MARKED")));

    view.setHighlightRules({});
    QVERIFY2(waitFor([&] { return magentaPixels() == 0; }, 3000), "the colour stayed after removing the rules");
    qInfo("magenta pixels with the rule: %d", coloured);

    // The rules editor gives back what it was given.
    HighlightDialog dialog(highlight::defaults());
    dialog.show();
    QCOMPARE(dialog.rules(), highlight::defaults());
    if (const QString snapshots = qEnvironmentVariable("SSHM_SNAPSHOT_DIR"); !snapshots.isEmpty()) {
        QTest::qWait(200);
        dialog.grab().save(QDir(snapshots).filePath(QStringLiteral("highlight-dialog.png")));
    }
#endif
}

// The credential audit window: problems and keys tabs, edit request for a
// connection, nothing secret in the visible text.
void SessionTest::credentialAuditDialog()
{
    ConnectionStore store;
    const auto add = [&](const QString &id, const QByteArray &password, const QString &folderName) {
        Node node;
        node.kind = Node::Kind::Host;
        node.id = id;
        node.name = id;
        node.conn.id = id;
        node.conn.name = id;
        node.conn.host = id + ".example";
        node.conn.password = password;
        node.conn.passwordChanged = QDateTime::currentDateTimeUtc();
        if (folderName.isEmpty()) {
            store.root.children.append(node);
            return;
        }
        Node folder;
        folder.kind = Node::Kind::Folder;
        folder.id = folderName;
        folder.name = folderName;
        folder.children.append(node);
        store.root.children.append(folder);
    };
    add(QStringLiteral("web01"), "Shared-Secret-2024!", QStringLiteral("Produzione"));
    add(QStringLiteral("web02"), "Shared-Secret-2024!", QString());
    add(QStringLiteral("legacy"), "1234", QString());

    CredentialAuditDialog dialog(store);
    dialog.resize(1000, 420);
    dialog.show();
    auto *tabs = dialog.findChild<QTabWidget *>();
    QVERIFY(tabs);
    QCOMPARE(tabs->tabText(0), QStringLiteral("Problemi (3)"));
    QCOMPARE(tabs->tabText(1), QStringLiteral("Chiavi (0)"));
    auto *problems = qobject_cast<QTreeWidget *>(tabs->widget(0));
    QVERIFY(problems);
    QCOMPARE(problems->topLevelItemCount(), 3);
    QCOMPARE(problems->topLevelItem(0)->text(1), QStringLiteral("legacy")); // the grave one first
    QCOMPARE(problems->topLevelItem(1)->text(1) + problems->topLevelItem(2)->text(1),
             QStringLiteral("Produzione / web01web02"));
    for (int row = 0; row < problems->topLevelItemCount(); ++row) {
        for (int column = 0; column < 4; ++column) {
            const QString text = problems->topLevelItem(row)->text(column);
            QVERIFY(!text.contains(QLatin1String("Shared-Secret")) && !text.contains(QLatin1String("1234")));
        }
    }
    QSignalSpy edit(&dialog, &CredentialAuditDialog::editRequested);
    problems->setCurrentItem(problems->topLevelItem(0));
    emit problems->itemDoubleClicked(problems->topLevelItem(0), 0);
    QCOMPARE(edit.count(), 1);
    QCOMPARE(edit.first().first().toString(), QStringLiteral("legacy"));
    if (const QString snapshots = qEnvironmentVariable("SSHM_SNAPSHOT_DIR"); !snapshots.isEmpty()) {
        QTest::qWait(200);
        dialog.grab().save(QDir(snapshots).filePath(QStringLiteral("audit.png")));
    }
}

// Commands that cannot run now stay in the palette: greyed, after the
// others, found by a search, never chosen.
void SessionTest::paletteUnavailableCommands()
{
    PaletteEntry split;
    split.kind = PaletteEntry::Kind::Action;
    split.title = QStringLiteral("Dividi affiancando");
    split.detail = QStringLiteral("Non disponibile: apri una sessione · Affianca");
    split.enabled = false;
    PaletteEntry theme;
    theme.kind = PaletteEntry::Kind::Action;
    theme.title = QStringLiteral("Tema scuro");
    theme.detail = QStringLiteral("Non attivo");
    PaletteEntry tabs;
    tabs.kind = PaletteEntry::Kind::Action;
    tabs.title = QStringLiteral("Vista a schede");
    tabs.detail = QStringLiteral("Attivo · Schede");

    CommandPalette palette;
    palette.setEntries({split, theme, tabs});
    palette.show();
    auto *list = palette.findChild<QListWidget *>();
    auto *search = palette.findChild<QLineEdit *>();
    QVERIFY(list && search);

    // Everything listed, the unavailable one last and greyed.
    QCOMPARE(list->count(), 3);
    QVERIFY(list->item(2)->text().startsWith(QStringLiteral("Dividi affiancando")));
    QVERIFY(!(list->item(2)->flags() & Qt::ItemIsEnabled));
    QVERIFY(list->item(0)->flags() & Qt::ItemIsEnabled);

    // Found by its short label too, but Enter does not choose it.
    search->setText(QStringLiteral("affianca"));
    QCOMPARE(list->count(), 1);
    QCOMPARE(list->currentRow(), -1);
    QTest::keyClick(search, Qt::Key_Return);
    QVERIFY(palette.isVisible());
    QCOMPARE(palette.result(), 0);

    // An available one is chosen.
    search->setText(QStringLiteral("schede"));
    QCOMPARE(list->currentRow(), 0);
    QTest::keyClick(search, Qt::Key_Return);
    QCOMPARE(palette.result(), int(QDialog::Accepted));
    QCOMPARE(palette.selectedEntry().title, QStringLiteral("Vista a schede"));
}

// The end bar's countdown: cancel stops it, otherwise Reconnect is requested
// once, as an automatic attempt.
void SessionTest::reconnectCountdown()
{
    Connection connection;
    connection.id = QStringLiteral("countdown");
    connection.name = QStringLiteral("countdown");
    connection.local = true;
    SessionView view(connection, shellPlan(QStringLiteral("exit 3")));
    view.show();
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    QSignalSpy reconnect(&view, &SessionView::reconnectRequested);
    view.start();
    QVERIFY(waitFor([&] { return ended.count() > 0; }));

    view.scheduleReconnect(1, 1, 10);
    view.cancelReconnect();
    QTest::qWait(2500);
    QCOMPARE(reconnect.count(), 0);
    QVERIFY(!view.isAutoReconnecting());

    view.scheduleReconnect(1, 2, 10);
    QVERIFY(waitFor([&] { return reconnect.count() > 0; }, 5000));
    QCOMPARE(reconnect.count(), 1);
    QVERIFY(view.isAutoReconnecting());
    QCOMPARE(view.reconnectAttempt(), 2);
    QTest::qWait(1500);
    QCOMPARE(reconnect.count(), 1); // once only
}

// Optional: the server goes away under an open session (SSHM_E2E_DROP is a
// command that stops it, e.g. "wsl -e docker pause <container>"); the
// session must end as a network failure, worth reconnecting.
void SessionTest::networkDropAgainstServer()
{
    const int port = qEnvironmentVariableIntValue("SSHM_E2E_PORT");
    const QString drop = qEnvironmentVariable("SSHM_E2E_DROP");
    if (port <= 0 || drop.isEmpty())
        QSKIP("set SSHM_E2E_PORT, SSHM_E2E_USER, SSHM_E2E_PASSWORD and SSHM_E2E_DROP to run");
    QTemporaryDir runtime;
    QVERIFY(runtime.isValid());

    Connection connection;
    connection.id = QStringLiteral("drop");
    connection.name = QStringLiteral("drop");
    connection.host = QStringLiteral("127.0.0.1");
    connection.port = quint16(port);
    connection.user = qEnvironmentVariable("SSHM_E2E_USER");
    connection.password = qEnvironmentVariable("SSHM_E2E_PASSWORD").toUtf8();
    connection.auth = AuthType::Password;
    connection.ssh.keepAliveSeconds = 3; // notice the drop quickly

    SshPlan plan = buildSshPlan(connection, {}, runtime.path());
    for (QString &arg : plan.args) {
        if (arg.startsWith(QLatin1String("UserKnownHostsFile=")))
            arg = QStringLiteral("UserKnownHostsFile=") + runtime.filePath(QStringLiteral("known_hosts"));
        else if (arg == QLatin1String("StrictHostKeyChecking=ask"))
            arg = QStringLiteral("StrictHostKeyChecking=accept-new");
    }
    for (QString &entry : plan.environment) {
        if (entry.startsWith(QLatin1String("SSH_ASKPASS=")))
            entry = QStringLiteral("SSH_ASKPASS=") + QStringLiteral(SSHMANAGER_EXE);
    }
    connection.clearSensitive();

    SessionView view(connection, plan);
    view.resize(800, 400);
    view.show();
    QSignalSpy ended(&view, &SessionView::sessionEnded);
    view.start();
    QTest::qWait(4000); // logged in
    if (!ended.isEmpty()) {
        const QString screen = runtime.filePath(QStringLiteral("early.txt"));
        QString ignored;
        view.saveOutput(screen, &ignored);
        qInfo("ended early: %s / %s", qPrintable(view.endReason()),
              qPrintable(readAll(screen).simplified().right(400)));
    }
    QVERIFY(ended.isEmpty());

#ifdef _WIN32
    QProcess::execute(QStringLiteral("cmd.exe"), {QStringLiteral("/c"), drop});
#else
    QProcess::execute(QStringLiteral("/bin/sh"), {QStringLiteral("-c"), drop});
#endif
    QVERIFY2(waitFor([&] { return ended.count() > 0; }, 60000), "the session did not notice the drop");
    qInfo("end: %s", qPrintable(view.endReason()));
    if (!view.endedByNetwork()) {
        const QString screen = runtime.filePath(QStringLiteral("screen.txt"));
        QString ignored;
        view.saveOutput(screen, &ignored);
        qInfo("terminal: %s", qPrintable(readAll(screen).simplified().right(400)));
#ifdef SSHMANAGER_QTW_EXIT_INFO
        qInfo("exit code %d, crashed %d", view.terminal()->exitCode(), int(view.terminal()->exitCrashed()));
#endif
    }
    QVERIFY2(view.endedByNetwork(), qPrintable(view.endReason()));
}

#ifdef _WIN32
namespace {

// A main window built like MainWindow: the ribbon tab widget in a top dock.
class ChromeWindow : public QMainWindow {
public:
    WindowChrome *chrome = nullptr;

protected:
    bool nativeEvent(const QByteArray &eventType, void *message, qintptr *result) override
    {
        if (chrome && chrome->handleNativeEvent(message, result))
            return true;
        return QMainWindow::nativeEvent(eventType, message, result);
    }
};

// Only the window itself (PrintWindow), never the screen.
void snapshotWindow(HWND hwnd, const QString &name)
{
    const QString folder = qEnvironmentVariable("SSHM_SNAPSHOT_DIR");
    if (folder.isEmpty())
        return;
    RECT rect;
    GetWindowRect(hwnd, &rect);
    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateCompatibleBitmap(screen, rect.right - rect.left, rect.bottom - rect.top);
    HGDIOBJ old = SelectObject(memory, bitmap);
    PrintWindow(hwnd, memory, PW_RENDERFULLCONTENT);
    SelectObject(memory, old);
    QImage::fromHBITMAP(bitmap).save(QDir(folder).filePath(name));
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
}

} // namespace
#endif

// Integrated title bar (WindowChrome) on a real window, briefly visible:
// no caption, native side and bottom borders, Qt and Win32 agreeing on the
// client area, hit-testing of each part of the tab row, maximize exactly on
// the work area, full screen, and switching it off and on again.
void SessionTest::windowChrome()
{
#ifndef _WIN32
    QSKIP("Windows only");
#else
    ChromeWindow window;
    window.setWindowTitle(QStringLiteral("chrome test"));
    auto *dock = new QDockWidget(&window);
    dock->setObjectName(QStringLiteral("ribbonDock"));
    dock->setFeatures(QDockWidget::NoDockWidgetFeatures);
    dock->setTitleBarWidget(new QWidget(dock));
    auto *tabs = new QTabWidget(dock);
    tabs->setDocumentMode(true);
    tabs->tabBar()->setExpanding(false);
    for (const QString &name : {QStringLiteral("Connections"), QStringLiteral("Sessions"),
                                QStringLiteral("View")}) {
        auto *page = new QWidget;
        page->setFixedHeight(60);
        tabs->addTab(page, name);
    }
    dock->setWidget(tabs);
    window.addDockWidget(Qt::TopDockWidgetArea, dock);
    window.setCentralWidget(new QTextEdit(&window));
    window.chrome = new WindowChrome(&window, tabs);
    window.chrome->setEnabled(true);
    window.setGeometry(80, 80, 900, 500);
    window.show();
    QVERIFY(QTest::qWaitForWindowExposed(&window));
    QTest::qWait(300);

    const HWND hwnd = reinterpret_cast<HWND>(window.winId());
    const qreal dpr = window.devicePixelRatioF();
    WindowChrome *chrome = window.chrome;

    struct Frame {
        RECT window;
        RECT client; // in screen coordinates
    };
    const auto frame = [&] {
        Frame f;
        GetWindowRect(hwnd, &f.window);
        RECT client;
        GetClientRect(hwnd, &client);
        POINT origin{0, 0};
        ClientToScreen(hwnd, &origin);
        f.client = {origin.x, origin.y, origin.x + client.right, origin.y + client.bottom};
        return f;
    };
    const auto hitScreen = [&](LONG x, LONG y) {
        return SendMessageW(hwnd, WM_NCHITTEST, 0, MAKELPARAM(LOWORD(x), LOWORD(y)));
    };
    // `pos` in window (logical) coordinates.
    const auto hit = [&](const QPoint &pos) {
        POINT p{LONG(qRound(pos.x() * dpr)), LONG(qRound(pos.y() * dpr))};
        ClientToScreen(hwnd, &p);
        return hitScreen(p.x, p.y);
    };
    const auto centerOf = [&](QWidget *widget) {
        return widget->mapTo(&window, widget->rect().center());
    };
    // Qt's idea of the client area, in physical pixels, against Win32's.
    const auto qtAgrees = [&](const Frame &f) {
        const QRect qt = window.geometry();
        return qAbs(qRound(qt.x() * dpr) - f.client.left) <= 1
               && qAbs(qRound(qt.y() * dpr) - f.client.top) <= 1
               && qAbs(qRound(qt.width() * dpr) - (f.client.right - f.client.left)) <= 1
               && qAbs(qRound(qt.height() * dpr) - (f.client.bottom - f.client.top)) <= 1;
    };

    // Normal window: the client area starts at the window's top edge, the
    // other three borders are the native (invisible) resize borders.
    Frame f = frame();
    QCOMPARE(f.client.top, f.window.top);
    const LONG border = f.client.left - f.window.left;
    QVERIFY(border > 0);
    QCOMPARE(f.window.right - f.client.right, border);
    QCOMPARE(f.window.bottom - f.client.bottom, border);
    QVERIFY2(qtAgrees(f), "Qt and Windows disagree on the client area");
    snapshotWindow(hwnd, QStringLiteral("chrome-normal.png"));

    QTabBar *bar = tabs->tabBar();
    const int rowMiddle = bar->mapTo(&window, QPoint(0, bar->height() / 2)).y();
    const QPoint onTab = bar->mapTo(&window, bar->tabRect(1).center());
    const QPoint emptyRow(bar->mapTo(&window, QPoint(bar->width(), 0)).x() + 40, rowMiddle);
    QCOMPARE(hit(onTab), LRESULT(HTCLIENT));
    QCOMPARE(hit(emptyRow), LRESULT(HTCAPTION));
    QCOMPARE(hit(QPoint(window.width() / 2, 1)), LRESULT(HTTOP));
    QCOMPARE(hit(QPoint(1, 1)), LRESULT(HTTOPLEFT));
    QCOMPARE(hit(QPoint(window.width() - 2, 1)), LRESULT(HTTOPRIGHT));
    QCOMPARE(hit(centerOf(chrome->maximizeButton())), LRESULT(HTMAXBUTTON));
    QCOMPARE(hit(centerOf(chrome->minimizeButton())), LRESULT(HTCLIENT));
    QCOMPARE(hit(centerOf(chrome->closeButton())), LRESULT(HTCLIENT));
    QCOMPARE(hit(centerOf(window.centralWidget())), LRESULT(HTCLIENT));
    QCOMPARE(hitScreen(f.window.left + border / 2, (f.window.top + f.window.bottom) / 2), LRESULT(HTLEFT));
    QCOMPARE(hitScreen((f.window.left + f.window.right) / 2, f.window.bottom - border / 2), LRESULT(HTBOTTOM));

    // Right click on the caption: the system menu (Qt keeps WM_CONTEXTMENU,
    // so WindowChrome opens it itself). The menu's own loop runs Qt timers.
    // Windows shows menus only for the foreground window: a test started in
    // the background may not get it.
    window.activateWindow();
    if (!QTest::qWaitForWindowActive(&window, 2000) || GetForegroundWindow() != hwnd) {
        qInfo("window not in the foreground: system menu not checked");
    } else {
        POINT p{LONG(qRound(emptyRow.x() * dpr)), LONG(qRound(emptyRow.y() * dpr))};
        ClientToScreen(hwnd, &p);
        bool menuShown = false;
        QTimer::singleShot(400, [&] {
            const HWND menu = FindWindowW(L"#32768", nullptr);
            menuShown = menu && IsWindowVisible(menu);
            EndMenu();
        });
        SendMessageW(hwnd, WM_NCRBUTTONUP, HTCAPTION, MAKELPARAM(LOWORD(p.x), LOWORD(p.y)));
        QVERIFY2(menuShown, "no system menu on right click");
        QTest::qWait(200);
    }

    // A click on the maximize button arrives as non-client messages.
    POINT maxPoint{LONG(qRound(centerOf(chrome->maximizeButton()).x() * dpr)),
                   LONG(qRound(centerOf(chrome->maximizeButton()).y() * dpr))};
    ClientToScreen(hwnd, &maxPoint);
    const LPARAM maxParam = MAKELPARAM(LOWORD(maxPoint.x), LOWORD(maxPoint.y));
    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTMAXBUTTON, maxParam);
    SendMessageW(hwnd, WM_NCLBUTTONUP, HTMAXBUTTON, maxParam);
    QVERIFY(waitFor([&] { return window.isMaximized(); }, 3000));
    QTest::qWait(400);

    // Maximized: the client area is exactly the monitor's work area (nothing
    // cut off at the top), and there is no top resize band.
    MONITORINFO monitor{};
    monitor.cbSize = sizeof(monitor);
    GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &monitor);
    f = frame();
    QCOMPARE(f.client.left, monitor.rcWork.left);
    QCOMPARE(f.client.top, monitor.rcWork.top);
    QCOMPARE(f.client.right, monitor.rcWork.right);
    QCOMPARE(f.client.bottom, monitor.rcWork.bottom);
    QVERIFY2(qtAgrees(f), "Qt and Windows disagree on the maximized client area");
    QCOMPARE(hit(QPoint(emptyRow.x(), 1)), LRESULT(HTCAPTION));
    snapshotWindow(hwnd, QStringLiteral("chrome-maximized.png"));

    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTMAXBUTTON, maxParam);
    SendMessageW(hwnd, WM_NCLBUTTONUP, HTMAXBUTTON, maxParam);
    QVERIFY(waitFor([&] { return !window.isMaximized(); }, 3000));
    QTest::qWait(300);
    QCOMPARE(frame().client.top, frame().window.top);

    // Full screen: the whole monitor.
    window.showFullScreen();
    QVERIFY(waitFor([&] { return window.isFullScreen(); }, 3000));
    QTest::qWait(400);
    f = frame();
    QCOMPARE(f.client.left, monitor.rcMonitor.left);
    QCOMPARE(f.client.top, monitor.rcMonitor.top);
    QCOMPARE(f.client.right, monitor.rcMonitor.right);
    QCOMPARE(f.client.bottom, monitor.rcMonitor.bottom);
    window.showNormal();
    QVERIFY(waitFor([&] { return !window.isFullScreen(); }, 3000));
    QTest::qWait(400);
    QCOMPARE(frame().client.top, frame().window.top);

    // Off: the native caption comes back and the buttons go away.
    chrome->setEnabled(false);
    QTest::qWait(300);
    f = frame();
    QVERIFY2(f.client.top - f.window.top > border, "the native caption did not come back");
    QVERIFY(!chrome->controls()->isVisible());
    QVERIFY(qtAgrees(f));
    QCOMPARE(hit(emptyRow), LRESULT(HTCLIENT));
    snapshotWindow(hwnd, QStringLiteral("chrome-off.png"));

    // And on again.
    chrome->setEnabled(true);
    QTest::qWait(300);
    f = frame();
    QCOMPARE(f.client.top, f.window.top);
    QVERIFY(chrome->controls()->isVisible());
    QVERIFY(qtAgrees(f));
#endif
}

// Characters typed with AltGr (Italian keyboard: AltGr+à '#', AltGr+ò '@',
// AltGr+è/+ '[' ']', with Shift '{' '}', AltGr+E '€'). The application
// starts Qt with "-platform windows:altgr" (main.cpp), so AltGr arrives as
// GroupSwitchModifier: the terminal must pass the characters unchanged.
// Without the option Qt reports Ctrl+Alt, which the terminal turns into Esc
// and control codes: checked here too, as the reason for the option.
void SessionTest::altGrCharacters()
{
#ifndef _WIN32
    QSKIP("Windows only");
#else
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    Connection connection;
    connection.id = QStringLiteral("altgr");
    connection.name = QStringLiteral("altgr");
    connection.local = true;
    SshPlan plan;
    plan.valid = true;
    plan.program = qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe"));
    plan.args = {QStringLiteral("/k"), QStringLiteral("echo ready")};
    SessionView view(connection, plan);
    view.resize(800, 300);
    view.show();
    view.start();
    QWidget *display = view.terminal()->focusProxy();
    QVERIFY(display);
    const QString screen = dir.filePath(QStringLiteral("screen.txt"));
    const auto output = [&] {
        QString ignored;
        view.saveOutput(screen, &ignored);
        return readAll(screen);
    };
    QVERIFY(waitFor([&] { return output().contains(QStringLiteral("ready")); }, 10000));

    const auto type = [&](const QString &text, Qt::KeyboardModifiers modifiers, int key = 0) {
        QKeyEvent press(QEvent::KeyPress, key ? key : text.at(0).unicode(), modifiers, text);
        QCoreApplication::sendEvent(display, &press);
        QKeyEvent release(QEvent::KeyRelease, key ? key : text.at(0).unicode(), modifiers, text);
        QCoreApplication::sendEvent(display, &release);
    };
    const auto typePlain = [&](const QString &text) {
        for (const QChar c : text)
            type(QString(c), Qt::NoModifier);
    };

    typePlain(QStringLiteral("echo MARK"));
    const Qt::KeyboardModifiers altGr = Qt::GroupSwitchModifier;
    type(QStringLiteral("#"), altGr);
    type(QStringLiteral("@"), altGr);
    type(QStringLiteral("["), altGr);
    type(QStringLiteral("]"), altGr);
    type(QStringLiteral("{"), altGr | Qt::ShiftModifier);
    type(QStringLiteral("}"), altGr | Qt::ShiftModifier);
    type(QStringLiteral("€"), altGr, Qt::Key_E);
    typePlain(QStringLiteral("END"));
    type(QStringLiteral("\r"), Qt::NoModifier, Qt::Key_Return);
    const QString expected = QStringLiteral("MARK#@[]{}€END");
    QVERIFY2(waitFor([&] { return output().count(expected) >= 2; }, 5000), // command line + echo
             qPrintable(output().right(300)));

    // The bytes themselves, from a terminal without a process: AltGr gives
    // the character; Ctrl+Alt (what Qt reports without the option) gives
    // Esc + character, which ssh passes on and bash reads as Meta-# (comment
    // out the line and run it). cmd hides this: ConPTY turns Esc+# back into
    // Alt+#, and cmd types '#'.
    QTermWidget bare(0);
    bare.resize(400, 200);
    QByteArray sent;
    connect(&bare, &QTermWidget::sendData, &bare,
            [&sent](const char *data, int size) { sent.append(data, size); });
    bare.startTerminalTeletype();
    bare.show();
    QWidget *bareDisplay = bare.focusProxy();
    QVERIFY(bareDisplay);
    const auto bytesFor = [&](const QString &text, Qt::KeyboardModifiers modifiers) {
        sent.clear();
        QKeyEvent press(QEvent::KeyPress, text.at(0).unicode(), modifiers, text);
        QCoreApplication::sendEvent(bareDisplay, &press);
        return sent;
    };
    QCOMPARE(bytesFor(QStringLiteral("#"), Qt::GroupSwitchModifier), QByteArray("#"));
    QCOMPARE(bytesFor(QStringLiteral("@"), Qt::GroupSwitchModifier), QByteArray("@"));
    QCOMPARE(bytesFor(QStringLiteral("#"), Qt::ControlModifier | Qt::AltModifier), QByteArray("\033#"));
    QVERIFY(bytesFor(QStringLiteral("@"), Qt::ControlModifier | Qt::AltModifier) != QByteArray("@"));
#endif
}

// macOS title bar (MacWindowChrome). The window flags only exist on macOS;
// the rest is plain Qt and runs here: room for the traffic lights, presses
// on the empty row move the window, tabs still work, double click zooms.
void SessionTest::macWindowChrome()
{
    QMainWindow window;
    auto *dock = new QDockWidget(&window);
    dock->setFeatures(QDockWidget::NoDockWidgetFeatures);
    dock->setTitleBarWidget(new QWidget(dock));
    auto *tabs = new QTabWidget(dock);
    tabs->setDocumentMode(true);
    tabs->tabBar()->setExpanding(false);
    for (const QString &name : {QStringLiteral("Connections"), QStringLiteral("Sessions")}) {
        auto *page = new QWidget;
        page->setFixedHeight(60);
        tabs->addTab(page, name);
    }
    dock->setWidget(tabs);
    window.addDockWidget(Qt::TopDockWidgetArea, dock);
    window.setCentralWidget(new QWidget(&window));
    auto *chrome = new MacWindowChrome(&window, tabs);
    chrome->setEnabled(true);
    window.setGeometry(100, 100, 800, 400);
    window.show();
    QVERIFY(QTest::qWaitForWindowExposed(&window));
    QTest::qWait(200);

    // The traffic lights' place, then the tabs.
    QWidget *space = chrome->trafficLightsSpace();
    QCOMPARE(tabs->cornerWidget(Qt::TopLeftCorner), space);
    QVERIFY(space->isVisible());
    QCOMPARE(space->width(), MacWindowChrome::kTrafficLightsWidth);
    QTabBar *bar = tabs->tabBar();
    QVERIFY(bar->mapTo(&window, QPoint(0, 0)).x() >= MacWindowChrome::kTrafficLightsWidth);

    // Presses: on the empty row a move, on a tab the tab.
    const int rowMiddle = bar->height() / 2;
    const QPoint emptyInBar(bar->width() - 20, rowMiddle);
    QVERIFY(bar->tabAt(emptyInBar) < 0);
    QTest::mousePress(bar, Qt::LeftButton, Qt::NoModifier, emptyInBar);
    QTest::mouseRelease(bar, Qt::LeftButton, Qt::NoModifier, emptyInBar);
    QCOMPARE(chrome->moveRequests(), 1);
    QTest::mousePress(space, Qt::LeftButton, Qt::NoModifier, space->rect().center());
    QTest::mouseRelease(space, Qt::LeftButton, Qt::NoModifier, space->rect().center());
    QCOMPARE(chrome->moveRequests(), 2);
    QCOMPARE(tabs->currentIndex(), 0);
    QTest::mouseClick(bar, Qt::LeftButton, Qt::NoModifier, bar->tabRect(1).center());
    QCOMPARE(tabs->currentIndex(), 1);
    QCOMPARE(chrome->moveRequests(), 2);

    // Double click on the empty row: zoom and back.
    QTest::mouseDClick(bar, Qt::LeftButton, Qt::NoModifier, emptyInBar);
    QVERIFY(waitFor([&] { return window.isMaximized(); }, 3000));
    QTest::mouseDClick(bar, Qt::LeftButton, Qt::NoModifier,
                       QPoint(bar->width() - 20, rowMiddle));
    QVERIFY(waitFor([&] { return !window.isMaximized(); }, 3000));

    // Full screen: macOS hides the traffic lights, the space goes too.
    window.showFullScreen();
    QVERIFY(waitFor([&] { return window.isFullScreen(); }, 3000));
    QVERIFY(waitFor([&] { return !space->isVisible(); }, 2000));
    window.showNormal();
    QVERIFY(waitFor([&] { return !window.isFullScreen(); }, 3000));
    QVERIFY(waitFor([&] { return space->isVisible(); }, 2000));

    // Off: no space, presses are the tab bar's again.
    chrome->setEnabled(false);
    QVERIFY(!tabs->cornerWidget(Qt::TopLeftCorner));
    QVERIFY(!space->isVisible());
    QTest::mousePress(bar, Qt::LeftButton, Qt::NoModifier, QPoint(bar->width() - 20, rowMiddle));
    QTest::mouseRelease(bar, Qt::LeftButton, Qt::NoModifier, QPoint(bar->width() - 20, rowMiddle));
    QCOMPARE(chrome->moveRequests(), 2);
}

// The settings window works through the main window's actions: check boxes
// mirror checkable actions both ways, a choice triggers one action of an
// exclusive group, a value list calls back, a button triggers its action.
void SessionTest::settingsDialog()
{
    QWidget owner;
    auto *toggle = new QAction(QStringLiteral("Automatic thing"), &owner);
    toggle->setCheckable(true);
    toggle->setToolTip(QStringLiteral("What the thing does"));
    QSignalSpy toggled(toggle, &QAction::toggled);

    auto *group = new QActionGroup(&owner);
    QList<QAction *> themes;
    for (const QString &name : {QStringLiteral("System"), QStringLiteral("Light"), QStringLiteral("Dark")}) {
        auto *action = group->addAction(name);
        action->setCheckable(true);
        themes << action;
    }
    themes.at(0)->setChecked(true);
    QSignalSpy darkTriggered(themes.at(2), &QAction::triggered);

    auto *command = new QAction(QStringLiteral("Open rules…"), &owner);
    QSignalSpy commandTriggered(command, &QAction::triggered);
    QVariant applied;

    using Item = SettingsDialog::Item;
    SettingsDialog dialog({{QStringLiteral("General"),
                            {{QStringLiteral("Group"),
                              {Item::check(toggle), Item::choice(QStringLiteral("Theme"), themes),
                               Item::valueList(QStringLiteral("Delay"),
                                               {{1, QStringLiteral("One")}, {5, QStringLiteral("Five")}}, 5,
                                               [&applied](const QVariant &value) { applied = value; }),
                               Item::button(command)}}}}},
                          &owner);

    auto *check = dialog.findChild<QCheckBox *>();
    QVERIFY(check);
    QCOMPARE(check->text(), QStringLiteral("Automatic thing"));
    QVERIFY(!check->isChecked());
    // The action's tooltip is written under the box.
    bool described = false;
    for (QLabel *label : dialog.findChildren<QLabel *>())
        described |= label->text() == QStringLiteral("What the thing does");
    QVERIFY(described);

    check->setChecked(true);
    QVERIFY(toggle->isChecked());
    QCOMPARE(toggled.count(), 1);
    toggle->setChecked(false); // from elsewhere (ribbon, palette)
    QVERIFY(!check->isChecked());

    const QList<QComboBox *> combos = dialog.findChildren<QComboBox *>();
    QCOMPARE(combos.size(), 2);
    QComboBox *theme = combos.at(0)->count() == 3 ? combos.at(0) : combos.at(1);
    QComboBox *delay = theme == combos.at(0) ? combos.at(1) : combos.at(0);
    QCOMPARE(theme->currentText(), QStringLiteral("System"));
    QCOMPARE(delay->currentText(), QStringLiteral("Five"));
    emit theme->activated(2);
    QCOMPARE(darkTriggered.count(), 1);
    QVERIFY(themes.at(2)->isChecked());
    emit delay->activated(0);
    QCOMPARE(applied.toInt(), 1);

    auto *button = dialog.findChild<QPushButton *>();
    QVERIFY(button);
    QCOMPARE(button->text(), QStringLiteral("Open rules…"));
    QVERIFY(!button->autoDefault());
    button->click();
    QCOMPARE(commandTriggered.count(), 1);
}

// The keys the terminal keeps for the shell; the palette shows the other
// shortcut of an action (Ctrl+Shift+W for "Close session", not Ctrl+W).
void SessionTest::shellKeys()
{
    QVERIFY(SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+W"))[0]));
    QVERIFY(SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+L"))[0]));
    QVERIFY(SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+Q"))[0]));
    QVERIFY(!SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+K"))[0]));
    QVERIFY(!SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+Shift+W"))[0]));
    QVERIFY(!SessionView::isShellKey(QKeySequence(QStringLiteral("Alt+W"))[0]));
    QVERIFY(!SessionView::isShellKey(QKeySequence(QStringLiteral("Ctrl+PgUp"))[0]));
    QVERIFY(!SessionView::isShellKey(QKeySequence(QStringLiteral("F11"))[0]));
}

QTEST_MAIN(SessionTest)
#include "test_session.moc"
