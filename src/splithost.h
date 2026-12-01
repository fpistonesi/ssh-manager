#pragma once

#include <QList>
#include <QPointer>
#include <QWidget>

class QSplitter;
class SessionView;

// Several sessions side by side or one above the other in one MDI window or
// tab: a tree of QSplitters. Used only once a session is split; with a single
// session left, MainWindow puts it back directly in its window. The pane with
// the focus is the current one and is outlined.
class SplitHost : public QWidget {
    Q_OBJECT

public:
    explicit SplitHost(SessionView *first, QWidget *parent = nullptr);
    ~SplitHost() override;

    QList<SessionView *> sessions() const;
    bool contains(const SessionView *session) const;
    SessionView *current() const;
    void setCurrent(SessionView *session);

    // `added` next to `target`: to its right (Qt::Horizontal) or below it.
    void split(SessionView *target, SessionView *added, Qt::Orientation orientation);
    // Takes `session` out (parent cleared, not closed); empty splitters go.
    void remove(SessionView *session);
    // `fresh` in place of `old` (Reconnect); `old` is taken out, not closed.
    void replace(SessionView *old, SessionView *fresh);
    // The last session, taken out; the host is then empty.
    SessionView *takeLast();

signals:
    // Another pane got the focus (or the current one went away).
    void currentChanged(SplitHost *self);

protected:
    void closeEvent(QCloseEvent *event) override;

private:
    void onFocusChanged(QWidget *old, QWidget *now);
    void collapse(QSplitter *splitter);
    void updateFrames();

    QSplitter *root_ = nullptr;
    QPointer<SessionView> current_;
};
