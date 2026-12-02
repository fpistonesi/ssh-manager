#pragma once

// Windows only: the native title bar is replaced by the ribbon's tab row.
//
// The window keeps its native frame (WS_CAPTION | WS_THICKFRAME): only the
// caption is removed from the non-client area in WM_NCCALCSIZE, the way
// Windows Terminal does it. Borders, shadow, rounded corners, Aero Snap,
// minimize/maximize animations and the system menu stay native, and Qt's
// frame margin logic (calculateFullFrameMargins) sees a "typical" frame.
//
// In WM_NCHITTEST the empty parts of the tab row become the caption (drag,
// double-click to maximize, right-click for the system menu), the top few
// pixels resize, and the maximize button answers HTMAXBUTTON so Windows 11
// shows Snap Layouts on hover.

#include <QAbstractButton>
#include <QObject>
#include <QPointer>

class QLabel;
class QMainWindow;
class QTabWidget;

// Minimize, maximize/restore and close, drawn like the Windows 11 caption
// buttons with the application palette.
class CaptionButton : public QAbstractButton {
    Q_OBJECT

public:
    enum class Kind { Minimize, Maximize, Close };

    CaptionButton(Kind kind, QWidget *parent = nullptr);
    Kind kind() const { return kind_; }

    // The maximize button gets non-client mouse messages (HTMAXBUTTON), not
    // Qt events: the window procedure reports hover and press here.
    void setNativeHover(bool hover);
    void setNativePressed(bool pressed);
    bool isHighlighted() const;

    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    Kind kind_;
    bool hover_ = false;
    bool nativeHover_ = false;
    bool nativePressed_ = false;
};

class WindowChrome : public QObject {
    Q_OBJECT

public:
    // `titleRow`: the tab widget whose tab row becomes the title bar.
    WindowChrome(QMainWindow *window, QTabWidget *titleRow);

    void setEnabled(bool enabled);
    bool isEnabled() const { return enabled_; }

    // Widgets placed between the title and the caption buttons (search
    // field, settings, help); taken out again by whoever puts them elsewhere.
    void setTools(QWidget *tools);

    // Called from the window's nativeEvent().
    bool handleNativeEvent(void *message, qintptr *result);

    enum class Hit { Client, Caption, Top, TopLeft, TopRight, Maximize };
    // `pos` in window coordinates (logical pixels).
    Hit hitTest(const QPoint &pos) const;

    CaptionButton *maximizeButton() const { return max_; }
    CaptionButton *minimizeButton() const { return min_; }
    CaptionButton *closeButton() const { return close_; }
    QWidget *controls() const { return controls_; }

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void applyFrame();
    void updateTitle();
    void updateMaximizeGlyph();

    QMainWindow *window_;
    QPointer<QTabWidget> row_;
    QWidget *controls_ = nullptr;
    QPointer<QWidget> tools_;
    QWidget *icon_ = nullptr;
    QLabel *title_ = nullptr;
    CaptionButton *min_ = nullptr;
    CaptionButton *max_ = nullptr;
    CaptionButton *close_ = nullptr;
    bool enabled_ = false;
    bool maxPressed_ = false;
    bool trackingLeave_ = false;
};
