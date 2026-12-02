#pragma once

// Settings window: preferences that are set once in a while, kept out of the
// ribbon. Every item is bound to an existing QAction of the main window, so
// the window adds no setting logic of its own: a check box mirrors a
// checkable action both ways, a choice triggers one action of an exclusive
// group, a button triggers its action. Changes apply at once.

#include <QDialog>
#include <QList>
#include <QPair>
#include <QString>
#include <QVariant>

#include <functional>

class QAction;
class QTabWidget;

class SettingsDialog : public QDialog {
    Q_OBJECT

public:
    struct Item {
        enum class Kind { Check, Choice, Values, Button, Note };
        Kind kind = Kind::Note;
        QString label;
        QAction *action = nullptr;      // Check, Button
        QList<QAction *> choices;       // Choice: exclusive checkable actions
        QList<QPair<QVariant, QString>> values; // Values
        QVariant current;               // Values
        std::function<void(const QVariant &)> apply; // Values
        QString description;            // shown under the item

        // A check box for a checkable action (its tooltip as description).
        static Item check(QAction *action);
        // A combo box choosing one of the exclusive checkable `choices`.
        static Item choice(const QString &label, const QList<QAction *> &choices,
                           const QString &description = QString());
        // A combo box of plain values; `apply` gets the chosen one.
        static Item valueList(const QString &label, const QList<QPair<QVariant, QString>> &values,
                              const QVariant &current,
                              std::function<void(const QVariant &)> apply,
                              const QString &description = QString());
        // A push button running the action.
        static Item button(QAction *action, const QString &description = QString());
        static Item note(const QString &text);
    };

    struct Group {
        QString title;
        QList<Item> items;
    };

    struct Page {
        QString title;
        QList<Group> groups;
    };

    explicit SettingsDialog(const QList<Page> &pages, QWidget *parent = nullptr);

    QTabWidget *pages() const { return pages_; }

private:
    QTabWidget *pages_ = nullptr;
};
