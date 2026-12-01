#include "detachedwindow.h"

#include "sessionview.h"

#include <QAction>
#include <QCloseEvent>
#include <QEvent>
#include <QSettings>
#include <QVBoxLayout>

#include <qtermwidget.h>

DetachedWindow::DetachedWindow(SessionView *session)
    : QWidget(nullptr, Qt::Window)
{
    setAttribute(Qt::WA_DeleteOnClose);
    layout_ = new QVBoxLayout(this);
    layout_->setContentsMargins(0, 0, 0, 0);
    setSession(session);

    // F11 here: this window full screen (the main window's F11 is about the
    // main window).
    auto *fullScreen = new QAction(this);
    fullScreen->setShortcut(QKeySequence(Qt::Key_F11));
    connect(fullScreen, &QAction::triggered, this, [this] {
        if (isFullScreen())
            showNormal();
        else
            showFullScreen();
    });
    addAction(fullScreen);
}

SessionView *DetachedWindow::takeSession()
{
    SessionView *session = session_;
    if (session) {
        layout_->removeWidget(session);
        session->setParent(nullptr);
        session->setDetached(false);
    }
    session_ = nullptr;
    return session;
}

void DetachedWindow::setSession(SessionView *session)
{
    session_ = session;
    if (!session)
        return;
    session->setDetached(true);
    layout_->addWidget(session);
    session->show();
    setTitle(session->title());
}

void DetachedWindow::setTitle(const QString &title)
{
    setWindowTitle(title + QStringLiteral(" — SSH Manager"));
}

void DetachedWindow::saveGeometryForConnection() const
{
    if (session_ && !session_->connection().id.isEmpty()) {
        QSettings().setValue(QStringLiteral("detached/") + session_->connection().id,
                             saveGeometry());
    }
}

void DetachedWindow::restoreGeometryForConnection()
{
    const QByteArray saved =
        session_ ? QSettings().value(QStringLiteral("detached/") + session_->connection().id)
                       .toByteArray()
                 : QByteArray();
    // restoreGeometry() puts the window back on a screen that still exists.
    if (saved.isEmpty() || !restoreGeometry(saved))
        resize(940, 580);
}

void DetachedWindow::changeEvent(QEvent *event)
{
    if (event->type() == QEvent::ActivationChange && isActiveWindow()) {
        emit activated(this);
        if (session_)
            session_->terminal()->setFocus();
    }
    QWidget::changeEvent(event);
}

void DetachedWindow::closeEvent(QCloseEvent *event)
{
    saveGeometryForConnection();
    // The session ends with its window (WA_DeleteOnClose deletes it).
    if (session_ && !session_->close()) {
        event->ignore();
        return;
    }
    QWidget::closeEvent(event);
}
