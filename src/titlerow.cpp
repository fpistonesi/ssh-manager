#include "titlerow.h"

#include <QAbstractButton>
#include <QAbstractSpinBox>
#include <QComboBox>
#include <QLineEdit>
#include <QTabBar>
#include <QTabWidget>

namespace titlerow {

int bottom(const QWidget *window, const QTabWidget *row)
{
    if (!row || !row->isVisible())
        return -1;
    const QTabBar *bar = row->tabBar();
    return bar->mapTo(window, QPoint(0, bar->height())).y();
}

bool isEmptyAt(const QWidget *window, const QTabWidget *row, const QPoint &pos)
{
    if (pos.y() < 0 || pos.y() >= bottom(window, row))
        return false;
    for (const QWidget *w = window->childAt(pos); w && w != window; w = w->parentWidget()) {
        if (const auto *bar = qobject_cast<const QTabBar *>(w))
            return bar->tabAt(bar->mapFrom(window, pos)) < 0;
        if (qobject_cast<const QAbstractButton *>(w) || qobject_cast<const QLineEdit *>(w)
            || qobject_cast<const QComboBox *>(w) || qobject_cast<const QAbstractSpinBox *>(w))
            return false;
    }
    return true;
}

} // namespace titlerow
