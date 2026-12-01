#pragma once

#include "sshcommand.h"

#include <QByteArray>
#include <QColor>
#include <QElapsedTimer>
#include <QObject>
#include <QString>

class QProcess;
class QTimer;

// Monitoring bar under a session: load, CPU, memory, root disk, network and
// logged-in users, sampled every few seconds by one long-lived "ssh -T"
// running a POSIX loop (Windows OpenSSH has no ControlMaster to share the
// session's connection). It shows up in the server's logs as one more login.
namespace monitor {

// The loop, for "sh -s": every `seconds` a block "@@sample" ... "@@end".
QByteArray script(int seconds);

struct Sample {
    int cpus = 0;
    qint64 cpuTotal = -1; // jiffies from /proc/stat
    qint64 cpuIdle = -1;  // idle + iowait
    double load1 = -1;
    qint64 memTotalKb = 0;
    qint64 memAvailableKb = 0;
    int diskPercent = -1; // root filesystem
    qint64 diskUsedKb = 0;
    qint64 diskSizeKb = 0;
    qint64 rxBytes = -1;  // every interface but lo
    qint64 txBytes = -1;
    int users = -1;
};

// One block (the lines between "@@sample" and "@@end").
Sample parse(const QByteArray &block);

struct Stats {
    Sample sample;
    double cpuPercent = -1;   // needs two samples
    double rxPerSecond = -1;  // bytes
    double txPerSecond = -1;
    int memPercent() const;
};

// `previous` invalid (cpuTotal < 0): no CPU or network rate yet.
Stats compute(const Sample &previous, const Sample &current, qint64 elapsedMs);

struct Colors {
    QColor warning;
    QColor danger;
};
// One line of rich text for the bar ("CPU 12% · Carico 0.42 · RAM ...").
QString formatHtml(const Stats &stats, const Colors &colors);
QString formatRate(double bytesPerSecond);

} // namespace monitor

// Runs the monitoring ssh for one session and turns its output into Stats.
// Retries after a network problem or a host key not accepted yet (the
// session may still be asking); never after an authentication failure, so
// that no password dialog comes back every 30 seconds. Owns the plan's
// temporary files.
class SessionMonitor : public QObject {
    Q_OBJECT

public:
    SessionMonitor(const SshPlan &plan, int intervalSeconds, QObject *parent = nullptr);
    ~SessionMonitor() override;

    void start();
    void stop();
    bool isRunning() const;

signals:
    void updated(const monitor::Stats &stats);
    // `final`: no retry will follow.
    void failed(const QString &reason, bool final);

private:
    void onOutput();
    void onFinished();

    SshPlan plan_;
    int interval_ = 5;
    QProcess *process_ = nullptr;
    QTimer *retry_ = nullptr;
    QByteArray buffer_;
    QByteArray errors_;
    monitor::Sample previous_;
    QElapsedTimer sinceLast_;
    bool stopped_ = false;
};
