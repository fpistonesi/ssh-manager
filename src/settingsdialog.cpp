#include "settingsdialog.h"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QScrollArea>
#include <QTabWidget>
#include <QVBoxLayout>

namespace {

// Menu texts carry an ellipsis and mnemonics: not in a form.
QString plainText(const QString &text)
{
    QString result = text;
    result.remove(QLatin1Char('&'));
    if (result.endsWith(QChar(0x2026)))
        result.chop(1);
    return result;
}

QLabel *descriptionLabel(const QString &text, QWidget *parent)
{
    auto *label = new QLabel(text, parent);
    label->setWordWrap(true);
    label->setForegroundRole(QPalette::PlaceholderText);
    label->setObjectName(QStringLiteral("settingsDescription"));
    return label;
}

} // namespace

SettingsDialog::Item SettingsDialog::Item::check(QAction *action)
{
    Item item;
    item.kind = Kind::Check;
    item.action = action;
    item.label = plainText(action->text());
    item.description = action->toolTip() != action->text() ? action->toolTip() : QString();
    return item;
}

SettingsDialog::Item SettingsDialog::Item::choice(const QString &label,
                                                  const QList<QAction *> &choices,
                                                  const QString &description)
{
    Item item;
    item.kind = Kind::Choice;
    item.label = label;
    item.choices = choices;
    item.description = description;
    return item;
}

SettingsDialog::Item SettingsDialog::Item::valueList(const QString &label,
                                                     const QList<QPair<QVariant, QString>> &values,
                                                     const QVariant &current,
                                                     std::function<void(const QVariant &)> apply,
                                                     const QString &description)
{
    Item item;
    item.kind = Kind::Values;
    item.label = label;
    item.values = values;
    item.current = current;
    item.apply = std::move(apply);
    item.description = description;
    return item;
}

SettingsDialog::Item SettingsDialog::Item::button(QAction *action, const QString &description)
{
    Item item;
    item.kind = Kind::Button;
    item.action = action;
    item.label = action->text();
    item.description = description;
    return item;
}

SettingsDialog::Item SettingsDialog::Item::note(const QString &text)
{
    Item item;
    item.kind = Kind::Note;
    item.description = text;
    return item;
}

SettingsDialog::SettingsDialog(const QList<Page> &pages, QWidget *parent) : QDialog(parent)
{
    setWindowTitle(tr("Impostazioni"));
    resize(620, 520);

    auto *layout = new QVBoxLayout(this);
    pages_ = new QTabWidget(this);
    layout->addWidget(pages_);

    for (const Page &page : pages) {
        auto *content = new QWidget;
        auto *pageLayout = new QVBoxLayout(content);
        for (const Group &group : page.groups) {
            auto *box = new QGroupBox(group.title, content);
            auto *form = new QFormLayout(box);
            form->setRowWrapPolicy(QFormLayout::WrapLongRows);
            form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
            for (const Item &item : group.items) {
                switch (item.kind) {
                case Item::Kind::Check: {
                    auto *check = new QCheckBox(item.label, box);
                    check->setChecked(item.action->isChecked());
                    check->setEnabled(item.action->isEnabled());
                    QAction *action = item.action;
                    connect(check, &QCheckBox::toggled, action, [action](bool on) {
                        if (action->isChecked() != on)
                            action->setChecked(on);
                    });
                    connect(action, &QAction::toggled, check, [check](bool on) {
                        if (check->isChecked() != on)
                            check->setChecked(on);
                    });
                    form->addRow(check);
                    break;
                }
                case Item::Kind::Choice: {
                    auto *combo = new QComboBox(box);
                    for (QAction *action : item.choices) {
                        combo->addItem(plainText(action->text()));
                        if (action->isChecked())
                            combo->setCurrentIndex(combo->count() - 1);
                    }
                    const QList<QAction *> choices = item.choices;
                    connect(combo, &QComboBox::activated, this, [choices](int index) {
                        if (QAction *action = choices.value(index); action && !action->isChecked())
                            action->trigger();
                    });
                    form->addRow(item.label, combo);
                    break;
                }
                case Item::Kind::Values: {
                    auto *combo = new QComboBox(box);
                    for (const auto &value : item.values) {
                        combo->addItem(value.second, value.first);
                        if (value.first == item.current)
                            combo->setCurrentIndex(combo->count() - 1);
                    }
                    const auto apply = item.apply;
                    connect(combo, &QComboBox::activated, this, [combo, apply](int index) {
                        if (apply)
                            apply(combo->itemData(index));
                    });
                    form->addRow(item.label, combo);
                    break;
                }
                case Item::Kind::Button: {
                    auto *button = new QPushButton(item.label, box);
                    // Not the dialog's default button: Enter must not open it.
                    button->setAutoDefault(false);
                    button->setEnabled(item.action->isEnabled());
                    QAction *action = item.action;
                    connect(button, &QPushButton::clicked, action, [action] { action->trigger(); });
                    auto *row = new QHBoxLayout;
                    row->addWidget(button);
                    row->addStretch();
                    form->addRow(row);
                    break;
                }
                case Item::Kind::Note:
                    break;
                }
                if (!item.description.isEmpty())
                    form->addRow(descriptionLabel(item.description, box));
            }
            pageLayout->addWidget(box);
        }
        pageLayout->addStretch();

        auto *scroll = new QScrollArea;
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setWidgetResizable(true);
        scroll->setWidget(content);
        pages_->addTab(scroll, page.title);
    }

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
}
