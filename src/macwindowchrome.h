#pragma once

// macOS: the ribbon's tab row shares the title bar with the traffic lights.
//
// Qt::ExpandedClientAreaHint (NSWindowStyleMaskFullSizeContentView) puts the
// content under the title bar and Qt::NoTitleBarBackgroundHint makes the bar
// transparent (Qt 6.9+). macOS keeps drawing the traffic lights and the
// centred title, and keeps the native resizing, zoom and full screen. The
// row leaves room on the left for the traffic lights; its empty parts move
// the window (QWindow::startSystemMove) and zoom it on double click.
//
// Not tried on a Mac. Apart from the two window flags (macOS only) it is
// plain Qt, and test_session exercises it on every platform.

#include <QObject>
#include <QPointer>

class QMainWindow;
class QTabWidget;
class QWidget;

class MacWindowChrome : public QObject {
    Q_OBJECT

public:
    // Width kept free for close, minimize and zoom (about 70 pt) plus a margin.
    static constexpr int kTrafficLightsWidth = 76;

    MacWindowChrome(QMainWindow *window, QTabWidget *titleRow);

    void setEnabled(bool enabled);
    bool isEnabled() const { return enabled_; }

    // The left corner widget reserving the traffic lights' place (hidden in
    // full screen, where macOS hides them).
    QWidget *trafficLightsSpace() const { return space_; }

    // Window move requests, for the test (startSystemMove needs a mouse
    // event from macOS to act on).
    int moveRequests() const { return moveRequests_; }

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void updateSpace();

    QMainWindow *window_;
    QPointer<QTabWidget> row_;
    QWidget *space_ = nullptr;
    bool enabled_ = false;
    int moveRequests_ = 0;
};
