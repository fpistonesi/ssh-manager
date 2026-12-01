#include "sessionlog.h"

#include "paths.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("SessionLog", text);
}

constexpr int kMaxLine = 16384; // binary garbage never grows a line forever

QString timestamp(const QDateTime &time)
{
    return time.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
}

} // namespace

SessionLog::~SessionLog()
{
    close();
}

QString SessionLog::folder()
{
    const QString stored = QSettings().value(QStringLiteral("logs/folder")).toString();
    if (!stored.isEmpty())
        return stored;
    // Portable installs keep their logs with them, like the vault.
    if (paths::isPortable())
        return QDir(paths::portableDir()).filePath(QStringLiteral("logs"));
    return QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation))
        .filePath(QStringLiteral("SSH Manager/logs"));
}

void SessionLog::setFolder(const QString &folder)
{
    QSettings().setValue(QStringLiteral("logs/folder"), folder);
}

bool SessionLog::logAllSessions()
{
    return QSettings().value(QStringLiteral("logs/all"), false).toBool();
}

void SessionLog::setLogAllSessions(bool enabled)
{
    QSettings().setValue(QStringLiteral("logs/all"), enabled);
}

QStringList SessionLog::logTags()
{
    return QSettings().value(QStringLiteral("logs/tags")).toStringList();
}

void SessionLog::setLogTags(const QStringList &tags)
{
    QStringList clean;
    for (const QString &tag : tags) {
        const QString trimmed = tag.trimmed();
        if (!trimmed.isEmpty() && !clean.contains(trimmed, Qt::CaseInsensitive))
            clean << trimmed;
    }
    QSettings().setValue(QStringLiteral("logs/tags"), clean);
}

int SessionLog::retentionDays()
{
    return qBound(0, QSettings().value(QStringLiteral("logs/retentionDays"), 0).toInt(), 3650);
}

void SessionLog::setRetentionDays(int days)
{
    QSettings().setValue(QStringLiteral("logs/retentionDays"), qBound(0, days, 3650));
}

bool SessionLog::shouldLog(bool connectionOption, const QStringList &connectionTags)
{
    if (connectionOption || logAllSessions())
        return true;
    const QStringList tags = logTags();
    for (const QString &tag : connectionTags) {
        if (tags.contains(tag.trimmed(), Qt::CaseInsensitive))
            return true;
    }
    return false;
}

int SessionLog::purgeOld(const QString &folder, int days)
{
    if (days <= 0 || folder.isEmpty())
        return 0;
    static const QRegularExpression ours(
        QStringLiteral("^\\d{4}-\\d{2}-\\d{2}_\\d{2}-\\d{2}-\\d{2}_.+\\.log$"));
    const QDateTime limit = QDateTime::currentDateTime().addDays(-days);
    int removed = 0;
    const QFileInfoList files = QDir(folder).entryInfoList(QDir::Files | QDir::NoSymLinks);
    for (const QFileInfo &info : files) {
        if (!ours.match(info.fileName()).hasMatch() || info.lastModified() >= limit)
            continue;
        if (QFile::remove(info.absoluteFilePath()))
            ++removed;
    }
    return removed;
}

bool SessionLog::open(const QString &folder, const QString &name, const QString &title,
                      QString *error)
{
    close();
    if (!QDir().mkpath(folder)) {
        if (error)
            *error = tr("Impossibile creare la cartella %1.").arg(QDir::toNativeSeparators(folder));
        return false;
    }

    QString safeName = name;
    safeName.replace(QRegularExpression(QStringLiteral("[^A-Za-z0-9._-]+")), QStringLiteral("_"));
    if (safeName.isEmpty())
        safeName = QStringLiteral("session");
    const QDateTime now = QDateTime::currentDateTime();
    const QString base = QDir(folder).filePath(now.toString(QStringLiteral("yyyy-MM-dd_HH-mm-ss"))
                                               + QLatin1Char('_') + safeName.left(60));
    QString path = base + QStringLiteral(".log");
    for (int i = 2; QFile::exists(path); ++i)
        path = base + QStringLiteral("_%1.log").arg(i);

    file_.setFileName(path);
    if (!file_.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (error)
            *error = tr("Impossibile creare %1: %2")
                         .arg(QDir::toNativeSeparators(path), file_.errorString());
        return false;
    }
    // The output may contain anything the user saw: readable by the owner only.
    file_.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);

    state_ = State::Text;
    params_.clear();
    line_.clear();
    column_ = 0;
    alternate_ = false;
    file_.write(QStringLiteral("# SSH Manager — %1\n# %2 %3\n\n")
                    .arg(title, tr("Inizio:"), timestamp(now))
                    .toUtf8());
    file_.flush();
    return true;
}

void SessionLog::close(const QString &footer)
{
    if (!file_.isOpen())
        return;
    if (!line_.isEmpty())
        endLine();
    QString tail = QStringLiteral("\n# %1 %2").arg(tr("Fine:"), timestamp(QDateTime::currentDateTime()));
    if (!footer.isEmpty())
        tail += QStringLiteral(" — ") + footer;
    file_.write((tail + QLatin1Char('\n')).toUtf8());
    file_.close();
}

QString SessionLog::filterForTest(const QString &chunk)
{
    SessionLog log;
    QString out;
    log.testSink_ = &out;
    log.timestamps_ = false;
    log.write(chunk);
    return out;
}

void SessionLog::write(const QString &chunk)
{
    if (!file_.isOpen() && !testSink_)
        return;
    for (const QChar c : chunk)
        handleChar(c);
    if (file_.isOpen())
        file_.flush();
}

void SessionLog::handleChar(QChar c)
{
    const ushort u = c.unicode();
    switch (state_) {
    case State::Text:
        if (u == 0x1b) {
            state_ = State::Escape;
        } else if (u == 0x9b) { // 8-bit CSI
            params_.clear();
            state_ = State::Csi;
        } else if (u == '\n') {
            endLine();
        } else if (u == '\r') {
            column_ = 0;
        } else if (u == '\b') {
            column_ = qMax(0, column_ - 1);
        } else if (u == '\t') {
            do
                putChar(QLatin1Char(' '));
            while (column_ % 8 != 0);
        } else if (u >= 0x20 && u != 0x7f) {
            putChar(c);
        }
        break;
    case State::Escape:
        if (u == '[') {
            params_.clear();
            state_ = State::Csi;
        } else if (u == ']' || u == 'P' || u == '_' || u == '^' || u == 'X') {
            state_ = State::String; // OSC, DCS, APC, PM, SOS: up to BEL or ST
        } else if (u == '(' || u == ')' || u == '*' || u == '+' || u == '#' || u == '%') {
            state_ = State::Charset;
        } else {
            state_ = State::Text; // two-character sequence (ESC 7, ESC =, ...)
        }
        break;
    case State::Csi:
        if (u >= 0x40 && u <= 0x7e) {
            handleCsi(c);
            state_ = State::Text;
        } else if (params_.size() < 64) {
            params_.append(c);
        }
        break;
    case State::String:
        if (u == 0x07)
            state_ = State::Text;
        else if (u == 0x1b)
            state_ = State::StringEscape;
        break;
    case State::StringEscape:
        state_ = u == '\\' ? State::Text : State::String;
        break;
    case State::Charset:
        state_ = State::Text;
        break;
    }
}

void SessionLog::handleCsi(QChar final)
{
    const ushort f = final.unicode();
    if (params_.startsWith(QLatin1Char('?'))) {
        // Alternate screen on/off: 47, 1047, 1049.
        const QStringList modes = params_.mid(1).split(QLatin1Char(';'));
        const bool alternate = modes.contains(QStringLiteral("1049"))
                               || modes.contains(QStringLiteral("1047"))
                               || modes.contains(QStringLiteral("47"));
        if (alternate && (f == 'h' || f == 'l')) {
            const bool entering = f == 'h';
            if (entering != alternate_) {
                if (entering && !line_.isEmpty())
                    endLine();
                alternate_ = entering;
                if (entering)
                    writeLine(tr("[programma a schermo intero: output non registrato]"),
                              QDateTime::currentDateTime());
            }
        }
        return;
    }

    const int n = qMax(1, params_.section(QLatin1Char(';'), 0, 0).toInt());
    switch (f) {
    case 'K': // erase in line: 0 to the end, 1 to the start, 2 all
        if (params_.isEmpty() || params_ == QLatin1String("0"))
            line_.truncate(column_);
        else if (params_ == QLatin1String("2"))
            line_.clear();
        break;
    case 'C': // cursor forward
        column_ += n;
        break;
    case 'D': // cursor back
        column_ = qMax(0, column_ - n);
        break;
    case 'G': // cursor to column
        column_ = n - 1;
        break;
    case 'P': // delete characters
        line_.remove(column_, n);
        break;
    case 'J': // erase display: keep what was already written
        if (params_ == QLatin1String("2") || params_ == QLatin1String("3")) {
            if (!line_.isEmpty())
                endLine();
            column_ = 0;
        }
        break;
    default:
        break; // colours, other cursor moves: not representable in text
    }
}

void SessionLog::putChar(QChar c)
{
    if (alternate_)
        return;
    if (line_.isEmpty() && column_ == 0)
        lineStart_ = QDateTime::currentDateTime();
    if (column_ > line_.size())
        line_.append(QString(column_ - line_.size(), QLatin1Char(' ')));
    if (column_ < line_.size())
        line_[column_] = c;
    else
        line_.append(c);
    ++column_;
    if (line_.size() >= kMaxLine)
        endLine();
}

void SessionLog::endLine()
{
    if (!alternate_) {
        if (!lineStart_.isValid())
            lineStart_ = QDateTime::currentDateTime();
        // Trailing blanks come from cursor moves and cleared cells.
        int end = line_.size();
        while (end > 0 && line_.at(end - 1) == QLatin1Char(' '))
            --end;
        writeLine(line_.left(end), lineStart_);
    }
    line_.clear();
    column_ = 0;
    lineStart_ = QDateTime();
}

void SessionLog::writeLine(const QString &text, const QDateTime &time)
{
    const QString line = timestamps_ ? QStringLiteral("[%1] %2\n").arg(timestamp(time), text)
                                     : text + QLatin1Char('\n');
    if (testSink_)
        testSink_->append(line);
    else if (file_.isOpen())
        file_.write(line.toUtf8());
}
