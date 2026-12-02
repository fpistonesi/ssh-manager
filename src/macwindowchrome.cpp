#include "macwindowchrome.h"
#include "titlerow.h"

#include <QEvent>
#include <QMainWindow>
#include <QMouseEvent>
#include <QTabBar>
#include <QTabWidget>
#include <QWindow>

namespace {

// QTabWidget sizes corner widgets from sizeHint(), which a plain QWidget
// without a layout leaves invalid (zero width).
class FixedSpace : public QWidget {
public:
    using QWidget::QWidget;
    QSize sizeHint() const override { return minimumSize(); }
};

} // namespace

MacWindowChrome::MacWindowChrome(QMainWindow *window, QTabWidget *titleRow)
    : QObject(window), window_(window), row_(titleRow)
{
    space_ = new FixedSpace(titleRow);
    space_->setObjectName(QStringLiteral("trafficLightsSpace"));
    space_->setFixedWidth(kTrafficLightsWidth);
    // QTabWidget gives a corner widget its preferred height, bottom aligned.
    space_->setMinimumHeight(28);
    space_->hide();

    // Mouse presses on the row: the tab bar, the tab widget around it and
    // the traffic lights' space (the row's empty parts are one of these).
    titleRow->installEventFilter(this);
    titleRow->tabBar()->installEventFilter(this);
    space_->installEventFilter(this);
    window_->installEventFilter(this);
}

void MacWindowChrome::setEnabled(bool enabled)
{
    if (enabled_ == enabled)
        return;
    enabled_ = enabled;

#if defined(Q_OS_MACOS) && QT_VERSION >= QT_VERSION_CHECK(6, 9, 0)
    // Applied by Qt as a style mask change, without recreating the window.
    const bool visible = window_->isVisible();
    window_->setWindowFlag(Qt::ExpandedClientAreaHint, enabled);
    window_->setWindowFlag(Qt::NoTitleBarBackgroundHint, enabled);
    if (visible && !window_->isVisible())
        window_->show();
#endif

    if (row_) {
        row_->setCornerWidget(enabled ? space_ : nullptr, Qt::TopLeftCorner);
        // The base line under the tabs would run under the traffic lights.
        row_->tabBar()->setDrawBase(!enabled);
    }
    updateSpace();
}

void MacWindowChrome::updateSpace()
{
    space_->setVisible(enabled_ && !window_->isFullScreen());
}

bool MacWindowChrome::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == window_) {
        if (event->type() == QEvent::WindowStateChange)
            updateSpace();
        return QObject::eventFilter(watched, event);
    }
    if (!enabled_)
        return QObject::eventFilter(watched, event);

    if (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonDblClick) {
        auto *mouse = static_cast<QMouseEvent *>(event);
        if (mouse->button() != Qt::LeftButton)
            return QObject::eventFilter(watched, event);
        const QPoint pos = window_->mapFromGlobal(mouse->globalPosition().toPoint());
        if (!titlerow::isEmptyAt(window_, row_, pos))
            return QObject::eventFilter(watched, event);

        if (event->type() == QEvent::MouseButtonDblClick) {
            // Zoom, like a double click on a native title bar (macOS lets the
            // user pick minimize instead: not followed here).
            window_->isMaximized() ? window_->showNormal() : window_->showMaximized();
        } else {
            ++moveRequests_;
#ifdef Q_OS_MACOS
            // Elsewhere (the test) a system move would start a modal loop.
            if (QWindow *handle = window_->windowHandle())
                handle->startSystemMove();
#endif
        }
        return true;
    }
    return QObject::eventFilter(watched, event);
}
