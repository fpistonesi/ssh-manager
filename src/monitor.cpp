#include "monitor.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QLocale>
#include <QProcess>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QStringList>
#include <QTimer>

namespace monitor {

QByteArray script(int seconds)
{
    // POSIX sh; every tool may be missing (busybox, containers): its line is
    // then absent and the bar leaves that value out.
    QByteArray text = QByteArrayLiteral(
        "LC_ALL=C; export LC_ALL\n"
        "n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)\n"
        "while :; do\n"
        "echo @@sample\n"
        "echo \"cpus $n\"\n"
        "head -n 1 /proc/stat 2>/dev/null\n"
        "printf 'load '; cat /proc/loadavg 2>/dev/null || echo\n"
        "grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null\n"
        "df -P -k / 2>/dev/null | tail -n 1 | sed 's/^/disk /'\n"
        "awk 'NR > 2 && $1 !~ /^lo:/ { sub(/:/, \" \"); rx += $2; tx += $10 }"
        " END { print \"net\", rx + 0, tx + 0 }' /proc/net/dev 2>/dev/null\n"
        "printf 'users '; who 2>/dev/null | wc -l\n"
        "echo @@end\n"
        "sleep @SECONDS@\n"
        "done\n");
    text.replace("@SECONDS@", QByteArray::number(qBound(1, seconds, 3600)));
    return text;
}

Sample parse(const QByteArray &block)
{
    Sample s;
    const QRegularExpression spaces(QStringLiteral("\\s+"));
    for (const QString &raw : QString::fromUtf8(block).split(QLatin1Char('\n'))) {
        const QStringList f = raw.trimmed().split(spaces, Qt::SkipEmptyParts);
        if (f.isEmpty())
            continue;
        const QString &key = f.at(0);
        if (key == QLatin1String("cpus")) {
            s.cpus = f.value(1).toInt();
        } else if (key == QLatin1String("cpu") && f.size() >= 5) {
            // cpu user nice system idle iowait irq softirq steal ...
            qint64 total = 0;
            for (int i = 1; i < qMin(f.size(), 9); ++i)
                total += f.at(i).toLongLong();
            s.cpuTotal = total;
            s.cpuIdle = f.at(4).toLongLong() + f.value(5).toLongLong();
        } else if (key == QLatin1String("load") && f.size() >= 2) {
            bool ok = false;
            const double load = f.at(1).toDouble(&ok);
            if (ok)
                s.load1 = load;
        } else if (key == QLatin1String("MemTotal:")) {
            s.memTotalKb = f.value(1).toLongLong();
        } else if (key == QLatin1String("MemAvailable:")) {
            s.memAvailableKb = f.value(1).toLongLong();
        } else if (key == QLatin1String("disk") && f.size() >= 7) {
            // disk Filesystem 1024-blocks Used Available Capacity Mounted-on
            s.diskSizeKb = f.at(2).toLongLong();
            s.diskUsedKb = f.at(3).toLongLong();
            bool ok = false;
            const int percent = QString(f.at(5)).remove(QLatin1Char('%')).toInt(&ok);
            if (ok)
                s.diskPercent = percent;
        } else if (key == QLatin1String("net") && f.size() >= 3) {
            s.rxBytes = f.at(1).toLongLong();
            s.txBytes = f.at(2).toLongLong();
        } else if (key == QLatin1String("users") && f.size() >= 2) {
            bool ok = false;
            const int users = f.at(1).toInt(&ok);
            if (ok)
                s.users = users;
        }
    }
    return s;
}

int Stats::memPercent() const
{
    if (sample.memTotalKb <= 0)
        return -1;
    return int(100.0 * (sample.memTotalKb - sample.memAvailableKb) / sample.memTotalKb + 0.5);
}

Stats compute(const Sample &previous, const Sample &current, qint64 elapsedMs)
{
    Stats stats;
    stats.sample = current;
    if (previous.cpuTotal >= 0 && current.cpuTotal > previous.cpuTotal) {
        const double total = double(current.cpuTotal - previous.cpuTotal);
        const double idle = double(current.cpuIdle - previous.cpuIdle);
        stats.cpuPercent = qBound(0.0, 100.0 * (1.0 - idle / total), 100.0);
    }
    // Counters that went down (reboot, interface gone) give no rate.
    if (elapsedMs > 0 && previous.rxBytes >= 0 && current.rxBytes >= previous.rxBytes
        && current.txBytes >= previous.txBytes) {
        stats.rxPerSecond = (current.rxBytes - previous.rxBytes) * 1000.0 / elapsedMs;
        stats.txPerSecond = (current.txBytes - previous.txBytes) * 1000.0 / elapsedMs;
    }
    return stats;
}

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("monitor", text);
}

QString sizeText(qint64 kilobytes)
{
    const double gib = kilobytes / (1024.0 * 1024.0);
    if (gib >= 1)
        return QLocale().toString(gib, 'f', gib < 10 ? 1 : 0) + QStringLiteral(" GB");
    return QLocale().toString(kilobytes / 1024.0, 'f', 0) + QStringLiteral(" MB");
}

QString colored(const QString &text, double value, double warn, double danger, const Colors &colors)
{
    if (value >= danger && colors.danger.isValid())
        return QStringLiteral("<b style=\"color:%1\">%2</b>").arg(colors.danger.name(), text);
    if (value >= warn && colors.warning.isValid())
        return QStringLiteral("<span style=\"color:%1\">%2</span>").arg(colors.warning.name(), text);
    return text;
}

} // namespace

QString formatRate(double bytesPerSecond)
{
    if (bytesPerSecond < 0)
        return QStringLiteral("—");
    if (bytesPerSecond >= 1024.0 * 1024.0)
        return QLocale().toString(bytesPerSecond / (1024.0 * 1024.0), 'f', 1) + QStringLiteral(" MB/s");
    if (bytesPerSecond >= 1024.0)
        return QLocale().toString(bytesPerSecond / 1024.0, 'f', 0) + QStringLiteral(" KB/s");
    return QLocale().toString(bytesPerSecond, 'f', 0) + QStringLiteral(" B/s");
}

QString formatHtml(const Stats &stats, const Colors &colors)
{
    const Sample &s = stats.sample;
    QStringList parts;
    if (stats.cpuPercent >= 0) {
        parts << colored(tr("CPU %1%").arg(qRound(stats.cpuPercent)), stats.cpuPercent, 75, 90,
                         colors);
    } else if (s.cpuTotal >= 0) {
        parts << tr("CPU …");
    }
    if (s.load1 >= 0) {
        const double perCpu = s.load1 / qMax(1, s.cpus);
        parts << colored(tr("Carico %1").arg(QLocale().toString(s.load1, 'f', 2)), perCpu, 1.0,
                         2.0, colors);
    }
    if (const int mem = stats.memPercent(); mem >= 0) {
        parts << colored(tr("RAM %1/%2 (%3%)")
                             .arg(sizeText(s.memTotalKb - s.memAvailableKb), sizeText(s.memTotalKb))
                             .arg(mem),
                         mem, 75, 90, colors);
    }
    if (s.diskPercent >= 0)
        parts << colored(tr("Disco / %1%").arg(s.diskPercent), s.diskPercent, 85, 95, colors);
    if (stats.rxPerSecond >= 0)
        parts << tr("Rete ↓ %1 ↑ %2").arg(formatRate(stats.rxPerSecond), formatRate(stats.txPerSecond));
    if (s.users >= 0)
        parts << tr("Utenti %1").arg(s.users);
    return parts.join(QStringLiteral(" · "));
}

} // namespace monitor

SessionMonitor::SessionMonitor(const SshPlan &plan, int intervalSeconds, QObject *parent)
    : QObject(parent), plan_(plan), interval_(qBound(1, intervalSeconds, 3600))
{
    // Never a host key question from this connection: if the key is not
    // known yet, the session (in the terminal) is asking; retry later.
    for (QString &arg : plan_.args) {
        if (arg.startsWith(QLatin1String("StrictHostKeyChecking=")))
            arg = QStringLiteral("StrictHostKeyChecking=yes");
    }
    retry_ = new QTimer(this);
    retry_->setSingleShot(true);
    connect(retry_, &QTimer::timeout, this, &SessionMonitor::start);
}

SessionMonitor::~SessionMonitor()
{
    stop();
    for (const QString &path : std::as_const(plan_.temporaryFiles))
        QFile::remove(path);
}

bool SessionMonitor::isRunning() const
{
    return process_ && process_->state() != QProcess::NotRunning;
}

void SessionMonitor::start()
{
    if (isRunning())
        return;
    stopped_ = false;
    if (!plan_.valid || !QFileInfo(plan_.program).isExecutable()) {
        emit failed(tr("ssh non disponibile"), true);
        return;
    }
    buffer_.clear();
    errors_.clear();
    previous_ = monitor::Sample();

    process_ = new QProcess(this);
    process_->setProgram(plan_.program);
    process_->setArguments(plan_.args + QStringList{QStringLiteral("sh -s")});
    QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
    for (const QString &entry : std::as_const(plan_.environment)) {
        const int equals = entry.indexOf(QLatin1Char('='));
        if (equals > 0)
            environment.insert(entry.left(equals), entry.mid(equals + 1));
    }
    process_->setProcessEnvironment(environment);
    connect(process_, &QProcess::readyReadStandardOutput, this, &SessionMonitor::onOutput);
    connect(process_, &QProcess::readyReadStandardError, this, [this] {
        errors_ += process_->readAllStandardError();
        if (errors_.size() > 8192)
            errors_.remove(0, errors_.size() - 8192);
    });
    connect(process_, &QProcess::finished, this, &SessionMonitor::onFinished);
    connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart && !stopped_)
            emit failed(tr("ssh non avviato"), true);
    });
    process_->start();
    // sh reads the whole loop, then runs it until the connection ends.
    process_->write(monitor::script(interval_));
    process_->closeWriteChannel();
}

void SessionMonitor::stop()
{
    stopped_ = true;
    retry_->stop();
    if (process_) {
        process_->disconnect(this);
        if (process_->state() != QProcess::NotRunning) {
            process_->kill();
            process_->waitForFinished(2000);
        }
        process_->deleteLater();
        process_ = nullptr;
    }
}

void SessionMonitor::onOutput()
{
    buffer_ += process_->readAllStandardOutput();
    for (;;) {
        const qsizetype begin = buffer_.indexOf("@@sample");
        if (begin < 0) {
            if (buffer_.size() > 65536) // no marker: noise (motd-like output)
                buffer_.clear();
            return;
        }
        const qsizetype end = buffer_.indexOf("@@end", begin);
        if (end < 0)
            return;
        const QByteArray block = buffer_.mid(begin + 8, end - begin - 8);
        buffer_.remove(0, end + 5);
        const monitor::Sample sample = monitor::parse(block);
        const qint64 elapsed = sinceLast_.isValid() ? sinceLast_.restart() : 0;
        if (!sinceLast_.isValid())
            sinceLast_.start();
        emit updated(monitor::compute(previous_, sample, elapsed));
        previous_ = sample;
    }
}

void SessionMonitor::onFinished()
{
    if (stopped_)
        return;
    const QString err = QString::fromUtf8(errors_);
    process_->deleteLater();
    process_ = nullptr;
    sinceLast_.invalidate();
    if (err.contains(QLatin1String("Permission denied"))
        || err.contains(QLatin1String("Too many authentication failures"))) {
        emit failed(tr("accesso non riuscito"), true);
        return;
    }
    if (err.contains(QLatin1String("Host key verification failed"))
        || err.contains(QLatin1String("No ED25519 host key is known"))
        || err.contains(QLatin1String("host key is known"))) {
        emit failed(tr("chiave del server non ancora accettata, nuovo tentativo tra poco"), false);
        retry_->start(15000);
        return;
    }
    emit failed(tr("connessione interrotta, nuovo tentativo tra 30 s"), false);
    retry_->start(30000);
}
