#pragma once

#include <QDateTime>
#include <QFile>
#include <QString>

// Plain-text session log: the terminal output with control sequences
// removed and a timestamp at the start of every line.
//
// Output arrives in arbitrary chunks, so escape sequences are parsed with a
// small state machine. Carriage returns overwrite the current line (progress
// bars end up as their final state), backspace and "erase line" are applied,
// and full-screen programs (alternate screen: vim, top, less...) are not
// recorded, only noted.
class SessionLog {
public:
    SessionLog() = default;
    ~SessionLog();
    SessionLog(const SessionLog &) = delete;
    SessionLog &operator=(const SessionLog &) = delete;

    // Creates <folder>/<date>_<name>.log; `title` goes in the header.
    bool open(const QString &folder, const QString &name, const QString &title, QString *error);
    void write(const QString &chunk);
    // Flushes the pending line, writes `footer` (if any) and closes.
    void close(const QString &footer = QString());

    bool isOpen() const { return file_.isOpen(); }
    QString path() const { return file_.fileName(); }

    // Settings shared by every session (QSettings "logs/...").
    static QString folder();
    static void setFolder(const QString &folder);
    static bool logAllSessions();
    static void setLogAllSessions(bool enabled);

    // Feeds `chunk` through the filter and returns the complete lines, for
    // tests; the timestamps are omitted.
    static QString filterForTest(const QString &chunk);

private:
    enum class State { Text, Escape, Csi, String, StringEscape, Charset };

    void handleChar(QChar c);
    void handleCsi(QChar final);
    void putChar(QChar c);
    void endLine();
    void writeLine(const QString &text, const QDateTime &time);

    QFile file_;
    State state_ = State::Text;
    QString params_;         // CSI parameters collected so far
    QString line_;
    int column_ = 0;
    QDateTime lineStart_;
    bool alternate_ = false; // full-screen program running
    bool timestamps_ = true;
    QString *testSink_ = nullptr;
};
