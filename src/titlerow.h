#pragma once

// The ribbon's tab row used as a title bar (WindowChrome on Windows,
// MacWindowChrome on macOS): which parts of it are empty, i.e. move the
// window instead of being clicked.

#include <QPoint>

class QTabWidget;
class QWidget;

namespace titlerow {

// Bottom edge of the tab row in `window` coordinates; -1 if it is hidden.
int bottom(const QWidget *window, const QTabWidget *row);

// `pos` (window coordinates) is on the tab row but not on a tab, a button,
// a text field or another control.
bool isEmptyAt(const QWidget *window, const QTabWidget *row, const QPoint &pos);

} // namespace titlerow
