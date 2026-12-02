// GetDpiForWindow / GetSystemMetricsForDpi: Windows 10 1607 and later.
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <windowsx.h>

#include "windowchrome.h"
#include "titlerow.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QMainWindow>
#include <QPainter>
#include <QTabBar>
#include <QTabWidget>
#include <QWindow>
#include <QtMath>

namespace {

// Resize border thickness of a frame at the window's DPI (8 px at 96 DPI):
// how far a maximized window reaches past the monitor on each side.
int frameThickness(HWND hwnd)
{
    const UINT dpi = GetDpiForWindow(hwnd);
    return GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi)
           + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
}

// The system menu (Restore, Move, Size, Minimize, Maximize, Close) at a
// screen position. DefWindowProc would show it from WM_CONTEXTMENU, but Qt
// takes that message for its own context menu events.
void showSystemMenu(HWND hwnd, int x, int y)
{
    HMENU menu = GetSystemMenu(hwnd, FALSE);
    if (!menu)
        return;
    const bool maximized = IsZoomed(hwnd);
    const auto enable = [menu](UINT command, bool on) {
        EnableMenuItem(menu, command, MF_BYCOMMAND | (on ? MF_ENABLED : MF_GRAYED));
    };
    enable(SC_RESTORE, maximized);
    enable(SC_MOVE, !maximized);
    enable(SC_SIZE, !maximized);
    enable(SC_MINIMIZE, true);
    enable(SC_MAXIMIZE, !maximized);
    enable(SC_CLOSE, true);
    SetMenuDefaultItem(menu, SC_CLOSE, FALSE);
    const UINT align = GetSystemMetrics(SM_MENUDROPALIGNMENT) ? TPM_RIGHTALIGN : TPM_LEFTALIGN;
    const BOOL command = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | align, x, y, 0, hwnd, nullptr);    if (command)
        PostMessageW(hwnd, WM_SYSCOMMAND, WPARAM(command), 0);
}

} // namespace

// --- CaptionButton ----------------------------------------------------------

CaptionButton::CaptionButton(Kind kind, QWidget *parent) : QAbstractButton(parent), kind_(kind)
{
    setFocusPolicy(Qt::NoFocus);
    setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);
    setAttribute(Qt::WA_Hover, true);
    switch (kind) {
    case Kind::Minimize:
        setToolTip(tr("Riduci a icona"));
        break;
    case Kind::Maximize:
        // No tooltip: Windows 11 shows Snap Layouts there.
        break;
    case Kind::Close:
        setToolTip(tr("Chiudi"));
        break;
    }
}

QSize CaptionButton::sizeHint() const
{
    return QSize(46, 32); // Windows 11 caption buttons at 100 %
}

void CaptionButton::setNativeHover(bool hover)
{
    if (nativeHover_ != hover) {
        nativeHover_ = hover;
        update();
    }
}

void CaptionButton::setNativePressed(bool pressed)
{
    if (nativePressed_ != pressed) {
        nativePressed_ = pressed;
        update();
    }
}

bool CaptionButton::isHighlighted() const
{
    return hover_ || nativeHover_ || isDown() || nativePressed_;
}

void CaptionButton::enterEvent(QEnterEvent *event)
{
    hover_ = true;
    update();
    QAbstractButton::enterEvent(event);
}

void CaptionButton::leaveEvent(QEvent *event)
{
    hover_ = false;
    update();
    QAbstractButton::leaveEvent(event);
}

void CaptionButton::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    const bool pressed = isDown() || nativePressed_;
    const bool active = window()->isActiveWindow();

    QColor glyph = palette().color(QPalette::WindowText);
    if (isHighlighted()) {
        if (kind_ == Kind::Close) {
            painter.fillRect(rect(), pressed ? QColor(0xc4, 0x2b, 0x1c, 0xe6) : QColor(0xc4, 0x2b, 0x1c));
            glyph = Qt::white;
        } else {
            QColor background = palette().color(QPalette::WindowText);
            background.setAlphaF(pressed ? 0.06 : 0.10);
            painter.fillRect(rect(), background);
        }
    } else if (!active) {
        glyph.setAlphaF(0.45);
    }

    // Glyphs on whole device pixels, 10 logical pixels wide, 1 px lines.
    const qreal dpr = devicePixelRatioF();
    painter.scale(1 / dpr, 1 / dpr);
    const int size = qRound(10 * dpr);
    const int line = qMax(1, qRound(dpr));
    const int left = qRound(width() * dpr / 2.0) - size / 2;
    const int top = qRound(height() * dpr / 2.0) - size / 2;
    QPen pen(glyph, line);
    pen.setCapStyle(Qt::FlatCap);
    pen.setJoinStyle(Qt::MiterJoin);
    painter.setPen(pen);
    painter.setBrush(Qt::NoBrush);
    const qreal half = line / 2.0;

    switch (kind_) {
    case Kind::Minimize:
        painter.drawLine(QPointF(left, top + size / 2 + half), QPointF(left + size, top + size / 2 + half));
        break;
    case Kind::Maximize:
        if (window()->isMaximized()) {
            const int offset = qRound(2 * dpr);
            const QRectF front(left + half, top + offset + half, size - offset - line, size - offset - line);
            painter.drawRect(front);
            painter.drawPolyline(QPolygonF({QPointF(left + offset + half, top + offset - half),
                                            QPointF(left + offset + half, top + half),
                                            QPointF(left + size - half, top + half),
                                            QPointF(left + size - half, top + size - offset - half),
                                            QPointF(left + size - offset + half, top + size - offset - half)}));
        } else {
            painter.drawRect(QRectF(left + half, top + half, size - line, size - line));
        }
        break;
    case Kind::Close:
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.drawLine(QPointF(left, top), QPointF(left + size, top + size));
        painter.drawLine(QPointF(left + size, top), QPointF(left, top + size));
        break;
    }
}

// --- WindowChrome -----------------------------------------------------------

WindowChrome::WindowChrome(QMainWindow *window, QTabWidget *titleRow)
    : QObject(window), window_(window), row_(titleRow)
{
    auto *icon = new QLabel(titleRow);
    icon->setAlignment(Qt::AlignCenter);
    icon->setFixedWidth(36);
    // QTabWidget gives a corner widget its preferred height, bottom aligned:
    // ask for the whole row so the icon is centred on it.
    icon->setMinimumHeight(32);
    icon->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Expanding);
    icon->setObjectName(QStringLiteral("titleBarIcon"));
    icon_ = icon;

    controls_ = new QWidget(titleRow);
    controls_->setObjectName(QStringLiteral("titleBarControls"));
    auto *layout = new QHBoxLayout(controls_);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    title_ = new QLabel(controls_);
    title_->setObjectName(QStringLiteral("titleBarTitle"));
    title_->setForegroundRole(QPalette::PlaceholderText);
    title_->setContentsMargins(0, 0, 16, 0);
    min_ = new CaptionButton(CaptionButton::Kind::Minimize, controls_);
    max_ = new CaptionButton(CaptionButton::Kind::Maximize, controls_);
    close_ = new CaptionButton(CaptionButton::Kind::Close, controls_);
    layout->addWidget(title_);
    layout->addWidget(min_);
    layout->addWidget(max_);
    layout->addWidget(close_);

    connect(min_, &QAbstractButton::clicked, window_, &QWidget::showMinimized);
    connect(max_, &QAbstractButton::clicked, this, [this] {
        window_->isMaximized() ? window_->showNormal() : window_->showMaximized();
    });
    connect(close_, &QAbstractButton::clicked, window_, &QWidget::close);

    icon_->hide();
    controls_->hide();
    window_->installEventFilter(this);
}

void WindowChrome::setEnabled(bool enabled)
{
    if (enabled_ == enabled)
        return;
    enabled_ = enabled;
    if (row_) {
        row_->setCornerWidget(enabled ? icon_ : nullptr, Qt::TopLeftCorner);
        row_->setCornerWidget(enabled ? controls_ : nullptr, Qt::TopRightCorner);
        icon_->setVisible(enabled);
        controls_->setVisible(enabled);
        // The base line under the tabs would stop where the buttons start.
        row_->tabBar()->setDrawBase(!enabled);
    }
    updateTitle();
    applyFrame();
}

void WindowChrome::setTools(QWidget *tools)
{
    tools_ = tools;
    if (!tools)
        return;
    // After the title, before the caption buttons.
    static_cast<QHBoxLayout *>(controls_->layout())->insertWidget(1, tools);
    tools->show();
    updateTitle();
}

void WindowChrome::applyFrame()
{
    // Only once the native window exists; the first show does it otherwise.
    if (!window_->testAttribute(Qt::WA_WState_Created))
        return;
    const HWND hwnd = reinterpret_cast<HWND>(window_->winId());
    // Asks for WM_NCCALCSIZE again: the caption goes away or comes back.
    SetWindowPos(hwnd, nullptr, 0, 0, 0, 0,
                 SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER
                     | SWP_NOACTIVATE);
}

void WindowChrome::updateTitle()
{
    if (!title_)
        return;
    const QString text = window_->windowTitle();
    // What is left of the row once icon, tabs, tools and buttons have their
    // room: the title gets it (up to 420 px), or is hidden on narrow windows.
    int room = 420;
    if (row_) {
        room = window_->width() - icon_->width() - row_->tabBar()->sizeHint().width()
               - 3 * min_->sizeHint().width() - 40;
        if (tools_ && tools_->parentWidget() == controls_)
            room -= tools_->sizeHint().width();
        room = qMin(room, 420);
    }
    title_->setVisible(enabled_ && room >= 80);
    title_->setText(title_->fontMetrics().elidedText(text, Qt::ElideMiddle, qMax(room, 0)));
    title_->setToolTip(text);
    const QIcon icon = window_->windowIcon();
    static_cast<QLabel *>(icon_)->setPixmap(icon.isNull() ? QPixmap() : icon.pixmap(QSize(16, 16), window_->devicePixelRatioF()));
}

void WindowChrome::updateMaximizeGlyph()
{
    max_->update();
}

WindowChrome::Hit WindowChrome::hitTest(const QPoint &pos) const
{
    const bool framed = !window_->isMaximized() && !window_->isFullScreen();
    if (framed) {
        // Top resize band inside the client area, where the frame used to be.
        const HWND hwnd = reinterpret_cast<HWND>(window_->winId());
        const qreal dpr = window_->devicePixelRatioF();
        const int thickness = qMax(1, qRound(frameThickness(hwnd) / dpr));
        const int band = qMax(2, thickness / 2);
        if (pos.y() >= 0 && pos.y() < band) {
            if (pos.x() < thickness)
                return Hit::TopLeft;
            if (pos.x() >= window_->width() - thickness)
                return Hit::TopRight;
            return Hit::Top;
        }
    }

    if (pos.y() < 0 || pos.y() >= titlerow::bottom(window_, row_))
        return Hit::Client;

    if (max_->isVisible() && max_->rect().contains(max_->mapFrom(window_, pos)))
        return Hit::Maximize;

    return titlerow::isEmptyAt(window_, row_, pos) ? Hit::Caption : Hit::Client;
}

bool WindowChrome::handleNativeEvent(void *message, qintptr *result)
{
    if (!enabled_)
        return false;
    MSG *msg = static_cast<MSG *>(message);

    switch (msg->message) {
    case WM_NCCALCSIZE: {
        if (!msg->wParam)
            return false;
        // Full screen (Qt drops the caption style): nothing to remove.
        if ((GetWindowLongPtrW(msg->hwnd, GWL_STYLE) & WS_CAPTION) != WS_CAPTION
            || window_->isFullScreen())
            return false;
        auto *params = reinterpret_cast<NCCALCSIZE_PARAMS *>(msg->lParam);
        const LONG top = params->rgrc[0].top;
        // Native left, right and bottom borders; the caption is ours.
        const LRESULT ret = DefWindowProcW(msg->hwnd, msg->message, msg->wParam, msg->lParam);
        params->rgrc[0].top = top;
        // Maximized windows reach past the monitor by the frame thickness.
        if (IsZoomed(msg->hwnd))
            params->rgrc[0].top += frameThickness(msg->hwnd);
        *result = ret;
        return true;
    }
    case WM_NCHITTEST: {
        // Side and bottom borders stay non-client: Windows answers for them.
        const LRESULT native = DefWindowProcW(msg->hwnd, msg->message, msg->wParam, msg->lParam);
        if (native != HTCLIENT) {
            *result = native;
            return true;
        }
        POINT point{GET_X_LPARAM(msg->lParam), GET_Y_LPARAM(msg->lParam)};
        ScreenToClient(msg->hwnd, &point);
        const qreal dpr = window_->devicePixelRatioF();
        const QPoint pos(qFloor(point.x / dpr), qFloor(point.y / dpr));
        switch (hitTest(pos)) {
        case Hit::Client:
            *result = HTCLIENT;
            break;
        case Hit::Caption:
            *result = HTCAPTION;
            break;
        case Hit::Top:
            *result = HTTOP;
            break;
        case Hit::TopLeft:
            *result = HTTOPLEFT;
            break;
        case Hit::TopRight:
            *result = HTTOPRIGHT;
            break;
        case Hit::Maximize:
            *result = HTMAXBUTTON;
            break;
        }
        return true;
    }
    // HTMAXBUTTON turns the mouse messages over the maximize button into
    // non-client ones: hover, press and click are handled here, and kept away
    // from DefWindowProc (it would act on its own invisible button).
    case WM_NCMOUSEMOVE:
        if (msg->wParam == HTMAXBUTTON) {
            max_->setNativeHover(true);
            if (!trackingLeave_) {
                TRACKMOUSEEVENT track{sizeof(TRACKMOUSEEVENT), TME_LEAVE | TME_NONCLIENT, msg->hwnd, 0};
                TrackMouseEvent(&track);
                trackingLeave_ = true;
            }
            *result = 0;
            return true;
        }
        max_->setNativeHover(false);
        max_->setNativePressed(false);
        maxPressed_ = false;
        return false;
    case WM_NCMOUSELEAVE:
        trackingLeave_ = false;
        max_->setNativeHover(false);
        max_->setNativePressed(false);
        maxPressed_ = false;
        return false;
    case WM_NCLBUTTONDOWN:
    case WM_NCLBUTTONDBLCLK:
        if (msg->wParam == HTMAXBUTTON) {
            maxPressed_ = true;
            max_->setNativePressed(true);
            *result = 0;
            return true;
        }
        return false;
    case WM_NCLBUTTONUP:
        if (msg->wParam == HTMAXBUTTON) {
            const bool click = maxPressed_;
            maxPressed_ = false;
            max_->setNativePressed(false);
            if (click)
                max_->click();
            *result = 0;
            return true;
        }
        maxPressed_ = false;
        max_->setNativePressed(false);
        return false;
    case WM_NCRBUTTONUP:
        if (msg->wParam == HTCAPTION) {
            showSystemMenu(msg->hwnd, GET_X_LPARAM(msg->lParam), GET_Y_LPARAM(msg->lParam));
            *result = 0;
            return true;
        }
        return false;
    default:
        return false;
    }
}

bool WindowChrome::eventFilter(QObject *watched, QEvent *event)
{
    if (watched == window_) {
        switch (event->type()) {
        case QEvent::WinIdChange:
        case QEvent::Show:
            if (enabled_)
                applyFrame();
            break;
        case QEvent::WindowTitleChange:
        case QEvent::WindowIconChange:
        case QEvent::Resize:
            updateTitle();
            break;
        case QEvent::WindowStateChange:
            updateMaximizeGlyph();
            break;
        case QEvent::ActivationChange:
            if (controls_)
                controls_->update();
            for (QWidget *button : {static_cast<QWidget *>(min_), static_cast<QWidget *>(max_),
                                    static_cast<QWidget *>(close_)})
                button->update();
            break;
        default:
            break;
        }
    }
    return QObject::eventFilter(watched, event);
}
