#include "splithost.h"

#include "sessionview.h"

#include <QApplication>
#include <QCloseEvent>
#include <QSplitter>
#include <QVBoxLayout>

namespace {

void equalSizes(QSplitter *splitter)
{
    const int total = splitter->orientation() == Qt::Horizontal ? splitter->width()
                                                                : splitter->height();
    const int count = splitter->count();
    if (count > 0)
        splitter->setSizes(QList<int>(count, qMax(1, total / count)));
}

} // namespace

SplitHost::SplitHost(SessionView *first, QWidget *parent)
    : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    root_ = new QSplitter(Qt::Horizontal, this);
    root_->setChildrenCollapsible(false);
    layout->addWidget(root_);
    root_->addWidget(first);
    first->show();
    current_ = first;
    connect(qApp, &QApplication::focusChanged, this, &SplitHost::onFocusChanged);
    updateFrames();
}

SplitHost::~SplitHost() = default;

QList<SessionView *> SplitHost::sessions() const
{
    return root_->findChildren<SessionView *>();
}

bool SplitHost::contains(const SessionView *session) const
{
    return session && sessions().contains(const_cast<SessionView *>(session));
}

SessionView *SplitHost::current() const
{
    if (current_ && contains(current_))
        return current_;
    const QList<SessionView *> all = sessions();
    return all.isEmpty() ? nullptr : all.first();
}

void SplitHost::setCurrent(SessionView *session)
{
    if (!contains(session) || session == current_)
        return;
    current_ = session;
    updateFrames();
    emit currentChanged(this);
}

void SplitHost::split(SessionView *target, SessionView *added, Qt::Orientation orientation)
{
    auto *parent = qobject_cast<QSplitter *>(target->parentWidget());
    if (!parent)
        return;
    const int index = parent->indexOf(target);
    if (parent->orientation() == orientation || parent->count() == 1) {
        parent->setOrientation(orientation);
        parent->insertWidget(index + 1, added);
        added->show();
        equalSizes(parent);
    } else {
        // Across the splitter's direction: a new splitter takes the target's place.
        auto *inner = new QSplitter(orientation);
        inner->setChildrenCollapsible(false);
        parent->replaceWidget(index, inner);
        inner->addWidget(target);
        inner->addWidget(added);
        target->show();
        added->show();
        inner->show();
        equalSizes(inner);
    }
    current_ = added;
    updateFrames();
}

void SplitHost::remove(SessionView *session)
{
    auto *parent = qobject_cast<QSplitter *>(session->parentWidget());
    if (!parent || !contains(session))
        return;
    session->hide();
    session->setParent(nullptr);
    collapse(parent);
    if (current_ == session)
        current_ = nullptr;
    current_ = current();
    updateFrames();
    emit currentChanged(this);
}

void SplitHost::replace(SessionView *old, SessionView *fresh)
{
    auto *parent = qobject_cast<QSplitter *>(old->parentWidget());
    if (!parent)
        return;
    const QList<int> sizes = parent->sizes();
    parent->replaceWidget(parent->indexOf(old), fresh);
    old->hide();
    old->setParent(nullptr);
    fresh->show();
    parent->setSizes(sizes);
    if (current_ == old || !current_)
        current_ = fresh;
    updateFrames();
}

SessionView *SplitHost::takeLast()
{
    SessionView *session = current();
    if (session) {
        session->hide();
        session->setParent(nullptr);
        session->setPaneFrame(SessionView::PaneFrame::None);
    }
    current_ = nullptr;
    return session;
}

// A splitter left with one pane gives it to its parent; an empty one goes.
void SplitHost::collapse(QSplitter *splitter)
{
    if (!splitter || splitter == root_)
        return;
    auto *parent = qobject_cast<QSplitter *>(splitter->parentWidget());
    if (!parent)
        return;
    if (splitter->count() == 1) {
        QWidget *child = splitter->widget(0);
        parent->replaceWidget(parent->indexOf(splitter), child);
        child->show();
        splitter->setParent(nullptr);
        splitter->deleteLater();
    } else if (splitter->count() == 0) {
        splitter->hide();
        splitter->setParent(nullptr);
        splitter->deleteLater();
        collapse(parent);
    }
}

void SplitHost::onFocusChanged(QWidget *, QWidget *now)
{
    for (QWidget *widget = now; widget && widget != this; widget = widget->parentWidget()) {
        if (auto *session = qobject_cast<SessionView *>(widget)) {
            if (contains(session))
                setCurrent(session);
            return;
        }
    }
}

void SplitHost::updateFrames()
{
    const QList<SessionView *> all = sessions();
    const SessionView *active = current();
    for (SessionView *session : all) {
        session->setPaneFrame(all.size() < 2         ? SessionView::PaneFrame::None
                              : session == active ? SessionView::PaneFrame::Current
                                                  : SessionView::PaneFrame::Other);
    }
}

void SplitHost::closeEvent(QCloseEvent *event)
{
    // Closing the window closes every pane's session.
    for (SessionView *session : sessions()) {
        if (!session->close()) {
            event->ignore();
            return;
        }
    }
    QWidget::closeEvent(event);
}
