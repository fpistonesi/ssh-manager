#include "linuxwindowchrome.h"
#include "titlerow.h"

#include <QApplication>
#include <QCursor>
#include <QEvent>
#include <QHBoxLayout>
#include <QMainWindow>
#include <QMouseEvent>
#include <QPainter>
#include <QTabBar>
#include <QTabWidget>
#include <QWindow>

namespace {

constexpr int kEdge = 6; // resize border width, logical pixels

Qt::Edges resizeEdges(const QPoint &pos, const QSize &size)
{
    Qt::Edges edges;
    if (pos.x() < kEdge)
        edges |= Qt::LeftEdge;
    else if (pos.x() >= size.width() - kEdge)
        edges |= Qt::RightEdge;
    if (pos.y() < kEdge)
        edges |= Qt::TopEdge;
    else if (pos.y() >= size.height() - kEdge)
        edges |= Qt::BottomEdge;
    return edges;
}

Qt::CursorShape cursorForEdges(Qt::Edges edges)
{
    const bool diag = (edges & Qt::TopEdge && edges & Qt::LeftEdge)
        || (edges & Qt::BottomEdge && edges & Qt::RightEdge);
    const bool anti = (edges & Qt::TopEdge && edges & Qt::RightEdge)
        || (edges & Qt::BottomEdge && edges & Qt::LeftEdge);
    if (diag)
        return Qt::SizeFDiagCursor;
    if (anti)
        return Qt::SizeBDiagCursor;
    if (edges & (Qt::LeftEdge | Qt::RightEdge))
        return Qt::SizeHorCursor;
    return Qt::SizeVerCursor;
}

} // namespace

LinuxCaptionButton::LinuxCaptionButton(Kind kind, QWidget *parent)
    : QAbstractButton(parent), kind_(kind)
{
    setFocusPolicy(Qt::NoFocus);
    setCursor(Qt::ArrowCursor);
}

void LinuxCaptionButton::setRestore(bool restore)
{
    if (restore_ == restore)
        return;
    restore_ = restore;
    update();
}

QSize LinuxCaptionButton::sizeHint() const
{
    return QSize(46, 30);
}

void LinuxCaptionButton::enterEvent(QEnterEvent *)
{
    hover_ = true;
    update();
}

void LinuxCaptionButton::leaveEvent(QEvent *)
{
    hover_ = false;
    update();
}

void LinuxCaptionButton::paintEvent(QPaintEvent *)
{
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const bool closeHover = hover_ && kind_ == Kind::Close;
    if (hover_)
        p.fillRect(rect(), closeHover ? QColor(0xE8, 0x11, 0x23)
                                      : palette().color(QPalette::Button).darker(115));
    QPen pen(closeHover ? QColor(Qt::white) : palette().color(QPalette::ButtonText));
    pen.setWidthF(1.2);
    p.setPen(pen);
    const QPointF c = QPointF(rect().center()) + QPointF(0.5, 0.5);
    switch (kind_) {
    case Kind::Minimize:
        p.drawLine(QPointF(c.x() - 5, c.y()), QPointF(c.x() + 5, c.y()));
        break;
    case Kind::Maximize:
        if (restore_) {
            p.drawRect(QRectF(c.x() - 5, c.y() - 3, 8, 8));
            p.drawLine(QPointF(c.x() - 3, c.y() - 5), QPointF(c.x() + 5, c.y() - 5));
            p.drawLine(QPointF(c.x() + 5, c.y() - 5), QPointF(c.x() + 5, c.y() + 3));
        } else {
            p.drawRect(QRectF(c.x() - 5, c.y() - 5, 10, 10));
        }
        break;
    case Kind::Close:
        p.drawLine(QPointF(c.x() - 5, c.y() - 5), QPointF(c.x() + 5, c.y() + 5));
        p.drawLine(QPointF(c.x() - 5, c.y() + 5), QPointF(c.x() + 5, c.y() - 5));
        break;
    }
}

LinuxWindowChrome::LinuxWindowChrome(QMainWindow *window, QTabWidget *titleRow)
    : QObject(window), window_(window), row_(titleRow)
{
    controls_ = new QWidget(titleRow);
    controls_->setObjectName(QStringLiteral("linuxCaptionControls"));
    auto *layout = new QHBoxLayout(controls_);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    layout->addStretch();
    min_ = new LinuxCaptionButton(LinuxCaptionButton::Kind::Minimize, controls_);
    max_ = new LinuxCaptionButton(LinuxCaptionButton::Kind::Maximize, controls_);
    close_ = new LinuxCaptionButton(LinuxCaptionButton::Kind::Close, controls_);
    layout->addWidget(min_);
    layout->addWidget(max_);
    layout->addWidget(close_);
    connect(min_, &QAbstractButton::clicked, window_, &QWidget::showMinimized);
    connect(max_, &QAbstractButton::clicked, this, [this] {
        window_->isMaximized() ? window_->showNormal() : window_->showMaximized();
    });
    connect(close_, &QAbstractButton::clicked, window_, &QWidget::close);
    controls_->hide();

    // Application level: the edges must resize even where a child widget
    // (ribbon, docks, terminal) covers the window's border.
    qApp->installEventFilter(this);
}

void LinuxWindowChrome::setEnabled(bool enabled)
{
    if (enabled_ == enabled)
        return;
    enabled_ = enabled;
    clearResizeCursor();

    const bool visible = window_->isVisible();
    window_->setWindowFlag(Qt::FramelessWindowHint, enabled);
    window_->setMouseTracking(enabled);
    if (visible && !window_->isVisible())
        window_->show();

    if (row_)
        row_->setCornerWidget(enabled ? controls_ : nullptr, Qt::TopRightCorner);
    controls_->setVisible(enabled);
    updateMaximizeGlyph();
}

void LinuxWindowChrome::setTools(QWidget *tools)
{
    auto *layout = static_cast<QHBoxLayout *>(controls_->layout());
    if (tools_ && tools_ != tools)
        layout->removeWidget(tools_);
    tools_ = tools;
    if (tools && layout->indexOf(tools) < 0) {
        layout->insertWidget(1, tools); // after the stretch, before the buttons
        tools->show();
    }
}

void LinuxWindowChrome::updateMaximizeGlyph()
{
    if (max_)
        max_->setRestore(window_->isMaximized());
}

void LinuxWindowChrome::clearResizeCursor()
{
    if (resizeCursor_) {
        QApplication::restoreOverrideCursor();
        resizeCursor_ = false;
    }
}

bool LinuxWindowChrome::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == window_ && event->type() == QEvent::WindowStateChange) {
        updateMaximizeGlyph();
        return QObject::eventFilter(watched, event);
    }
    if (!enabled_)
        return QObject::eventFilter(watched, event);

    auto *widget = qobject_cast<QWidget *>(watched);
    if (!widget || (widget != window_ && !window_->isAncestorOf(widget)))
        return QObject::eventFilter(watched, event);

    if (event->type() == QEvent::Leave) {
        clearResizeCursor();
        return QObject::eventFilter(watched, event);
    }

    const bool resizable = !window_->isMaximized() && !window_->isFullScreen();
    const bool onControls = controls_ && (widget == controls_ || controls_->isAncestorOf(widget));
    const bool onButton = qobject_cast<QAbstractButton *>(widget) != nullptr;

    if (event->type() == QEvent::MouseButtonPress || event->type() == QEvent::MouseButtonDblClick) {
        auto *mouse = static_cast<QMouseEvent *>(event);
        if (mouse->button() != Qt::LeftButton)
            return QObject::eventFilter(watched, event);
        const QPoint pos = window_->mapFromGlobal(mouse->globalPosition().toPoint());
        if (resizable && !onControls && !onButton) {
            const Qt::Edges edges = resizeEdges(pos, window_->size());
            if (edges) {
                clearResizeCursor();
                if (QWindow *handle = window_->windowHandle())
                    handle->startSystemResize(edges);
                return true;
            }
        }
        if (titlerow::isEmptyAt(window_, row_, pos)) {
            if (event->type() == QEvent::MouseButtonDblClick) {
                window_->isMaximized() ? window_->showNormal() : window_->showMaximized();
            } else if (QWindow *handle = window_->windowHandle()) {
                handle->startSystemMove();
            }
            return true;
        }
        return QObject::eventFilter(watched, event);
    }

    if (event->type() == QEvent::MouseMove && resizable && !onControls && !onButton) {
        auto *mouse = static_cast<QMouseEvent *>(event);
        const QPoint pos = window_->mapFromGlobal(mouse->globalPosition().toPoint());
        const Qt::Edges edges = resizeEdges(pos, window_->size());
        if (edges && !resizeCursor_) {
            QApplication::setOverrideCursor(QCursor(cursorForEdges(edges)));
            resizeCursor_ = true;
        } else if (!edges && resizeCursor_) {
            clearResizeCursor();
        }
    }
    return QObject::eventFilter(watched, event);
}
