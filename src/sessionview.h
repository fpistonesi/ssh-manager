#pragma once

#include "model.h"
#include "sessionend.h"
#include "sshcommand.h"

#include <QColor>
#include <QElapsedTimer>
#include <QList>
#include <QPair>
#include <QRegularExpression>
#include <QWidget>

#include <memory>

class QFrame;
class QKeyEvent;
class QLabel;
class QPushButton;
class QTermWidget;
class QTimer;
class SessionLog;
class SessionMonitor;

// One MDI session: a QTermWidget running the ssh client for a saved
// connection, with a small status strip and broadcast support.
class SessionView : public QWidget {
    Q_OBJECT

public:
    // Something happened in a session the user is not looking at.
    enum class Attention { None, Activity, Bell };

    SessionView(const Connection &connection, const SshPlan &plan, QWidget *parent = nullptr);
    ~SessionView() override;

    // Ctrl+letter keys that the terminal keeps for the shell (Ctrl+W deletes a
    // word, Ctrl+L clears...): every Ctrl+A..Z except Ctrl+K, the palette.
    static bool isShellKey(QKeyCombination key);

    const Connection &connection() const { return connection_; }
    QString title() const;
    QTermWidget *terminal() const { return terminal_; }

    bool isFinished() const { return finished_; }
    const SshPlan &plan() const { return plan_; }
    QString endReason() const { return endReason_.text; }
    Attention attention() const { return attention_; }
    // The window shows this session (clears the attention marker).
    void setActive(bool active);
    bool isIncludedInBroadcast() const { return included_; }
    void setIncludedInBroadcast(bool included);
    void setBroadcastActive(bool active);

    void sendKeyEvent(QKeyEvent *event);
    void sendText(const QString &text);
    void start();
    void applyTerminalProfile(const TerminalProfile &profile);

    // Automatic reconnection after a network failure (MainWindow decides).
    bool endedByNetwork() const { return finished_ && endReason_.network; }
    qint64 uptimeSeconds() const { return uptime_.isValid() ? uptime_.elapsed() / 1000 : 0; }
    int reconnectAttempt() const { return reconnectAttempt_; }
    void setReconnectAttempt(int attempt) { reconnectAttempt_ = attempt; }
    // Counts down in the end bar, then emits reconnectRequested().
    void scheduleReconnect(int seconds, int attempt, int maxAttempts);
    void cancelReconnect();
    bool isAutoReconnecting() const { return autoReconnecting_; }

    // Folder of the remote shell, as last reported with OSC 7; empty when it
    // does not report it (see Connection::followDirectory).
    QString remoteDirectory() const { return remoteDirectory_; }

    // Shown in its own top-level window instead of the main window's area.
    bool isDetached() const { return detached_; }
    void setDetached(bool detached) { detached_ = detached; }

    // In a split window: a thin margin around every pane, outlined in the
    // accent colour on the current one.
    enum class PaneFrame { None, Other, Current };
    void setPaneFrame(PaneFrame frame);

    // Monitoring bar under the terminal (monitor.h): `plan` is a command
    // plan for the same connection, owned from now on; it starts a few
    // seconds later, once the session has logged in.
    void setMonitorPlan(const SshPlan &plan, int intervalSeconds = 5);
    void setMonitorUnavailable(const QString &reason);

    // Keyword highlighting (highlight.h; needs qtermwidget patch 0005, does
    // nothing without it). An empty list turns it off.
    void setHighlightRules(const QList<QPair<QRegularExpression, QColor>> &rules);
    void removeMonitor();
    bool hasMonitor() const { return monitor_ != nullptr; }

    // Text log of the output from now on (see SessionLog).
    bool isLogging() const;
    QString logPath() const { return logPath_; } // current or last log file
    bool startLog(QString *error);
    void stopLog();
    // The scrollback and screen as plain text.
    bool saveOutput(const QString &path, QString *error);
    // Asks where, then saveOutput().
    void saveOutputAs();

signals:
    void loggingChanged(SessionView *self);
    void logFailed(SessionView *self, const QString &error);
    void keyPressed(SessionView *self, QKeyEvent *event);
    void pasteRequested(SessionView *self, const QString &text);
    // The program ended; `unexpected` when it was not a normal logout.
    void sessionEnded(SessionView *self, const QString &reason, bool unexpected);
    void reconnectRequested(SessionView *self);
    // "Terminate the tmux session on the server" (closing the window only
    // detaches from it).
    void tmuxKillRequested(SessionView *self);
    void attentionChanged(SessionView *self);
    void bellRang(SessionView *self);
    // "Quick connection to <selected host>" from the context menu.
    void quickConnectRequested(const QString &target);
    // "Notify me when the output stops" fired.
    void outputSettled(SessionView *self);
    // A command line was submitted at a shell prompt (read from the screen,
    // so text the terminal does not echo, like passwords, never shows up).
    void commandEntered(SessionView *self, const QString &command);
    // ssh refused the connection because the stored key of `hostName`
    // ("host" or "[host]:port", possibly a jump host) no longer matches.
    // `newFingerprint` is the key the server sent, when ssh printed it.
    void hostKeyChanged(SessionView *self, const QString &hostName, const QString &newFingerprint);
    void stateChanged();
    void remoteDirectoryChanged(SessionView *self, const QString &path);
    // "Detach into a separate window" / "Reattach" from the context menu.
    void detachToggleRequested(SessionView *self);
    // "Split side by side" (Qt::Horizontal) / "Split below" (Qt::Vertical).
    void splitRequested(SessionView *self, Qt::Orientation orientation);
    // "Close" in the end bar: the main window closes the session wherever it is.
    void closeRequested(SessionView *self);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;
    void closeEvent(QCloseEvent *event) override;
    void paintEvent(QPaintEvent *event) override;

private:
    void refreshStatus();
    void reconnectTick();
    void showEndBar(bool exitKnown, int exitCode);
    void setNotifyOnSilence(bool enabled);
    void setAttention(Attention attention);
    static bool copyOnSelect();
    void copySelection();
    void pasteClipboard();
    void showContextMenu(const QPoint &pos);
    void clearTerminal();
    void cleanupFiles();
    void terminateSession();

    Connection connection_;
    SshPlan plan_;
    QTermWidget *terminal_ = nullptr;
    QLabel *status_ = nullptr;
    bool included_ = true;
    bool broadcastActive_ = false;
    bool started_ = false;
    bool finished_ = false;
    QString recentOutput_; // tail of the output, to explain how the session ended
    sessionend::Reason endReason_;
    QElapsedTimer uptime_;
    QFrame *endBar_ = nullptr;
    QLabel *endIcon_ = nullptr;
    QLabel *endLabel_ = nullptr;
    QString endText_;          // the end bar text without the countdown
    QPushButton *cancelReconnect_ = nullptr;
    QTimer *reconnectTimer_ = nullptr;
    int reconnectSeconds_ = 0;
    int reconnectAttempt_ = 0;
    int reconnectMax_ = 0;
    bool autoReconnecting_ = false;
    QString remoteDirectory_;
    QString directoryHost_;
    bool directoryHostKnown_ = false;
    bool detached_ = false;
    PaneFrame paneFrame_ = PaneFrame::None;
    void setMonitorText(const QString &text, bool muted);
    QLabel *monitorBar_ = nullptr;
    SessionMonitor *monitor_ = nullptr;
    bool notifyOnSilence_ = false;
    bool sawOutput_ = false;
    bool terminating_ = false;
    bool active_ = true;
    Attention attention_ = Attention::None;
    std::unique_ptr<SessionLog> log_;
    QString logPath_;
#ifdef _WIN32
    bool clearPending_ = false;
#endif
};
