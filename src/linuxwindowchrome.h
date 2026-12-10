#pragma once

// Linux (experimental): frameless window whose title bar is the ribbon's tab
// row. The row's empty parts move the window (QWindow::startSystemMove) and
// zoom it on double click; the window edges resize (startSystemResize).
// Both go through the compositor, so they work on Wayland too. Minimize,
// maximize/restore and close are drawn here, Windows 11 style.

#include <QAbstractButton>
#include <QObject>
#include <QPointer>

class QMainWindow;
class QTabWidget;
class QWidget;

class LinuxCaptionButton : public QAbstractButton {
    Q_OBJECT

public:
    enum class Kind { Minimize, Maximize, Close };

    LinuxCaptionButton(Kind kind, QWidget *parent = nullptr);
    void setRestore(bool restore);

    QSize sizeHint() const override;

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    Kind kind_;
    bool hover_ = false;
    bool restore_ = false;
};

class LinuxWindowChrome : public QObject {
    Q_OBJECT

public:
    LinuxWindowChrome(QMainWindow *window, QTabWidget *titleRow);

    void setEnabled(bool enabled);
    bool isEnabled() const { return enabled_; }

    // Widgets placed between the tab row and the caption buttons.
    void setTools(QWidget *tools);

protected:
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void updateMaximizeGlyph();
    void clearResizeCursor();

    QMainWindow *window_;
    QPointer<QTabWidget> row_;
    QWidget *controls_ = nullptr;
    QPointer<QWidget> tools_;
    LinuxCaptionButton *min_ = nullptr;
    LinuxCaptionButton *max_ = nullptr;
    LinuxCaptionButton *close_ = nullptr;
    bool enabled_ = false;
    bool resizeCursor_ = false;
};
