#include "highlight.h"

#include <QColorDialog>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPixmap>
#include <QPushButton>
#include <QSettings>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>

namespace highlight {

namespace {
const char *const kRulesKey = "highlight/rules";
const char *const kEnabledKey = "highlight/enabled";
} // namespace

QList<Rule> defaults()
{
    // Readable on dark and light terminal backgrounds.
    return {
        {QStringLiteral(R"(\b(error|errors|fail|failed|failure|fatal|critical|denied|refused|panic|exception|segfault)\b)"),
         QColor(0xe5, 0x53, 0x4b)},
        {QStringLiteral(R"(\b(warn|warning|warnings|deprecated|timeout|timed out|retrying)\b)"),
         QColor(0xd2, 0x99, 0x22)},
        // "\b" after ")" would need a letter next: "active (running)" outside.
        {QStringLiteral(R"(\b(ok|success|successful|successfully|passed|done)\b|\bactive \(running\))"),
         QColor(0x3f, 0xb9, 0x50)},
    };
}

QString encode(const QList<Rule> &rules)
{
    QJsonArray array;
    for (const Rule &rule : rules) {
        array.append(QJsonObject{
            {QStringLiteral("pattern"), rule.pattern},
            {QStringLiteral("color"), rule.color.name()},
            {QStringLiteral("case"), rule.caseSensitive},
            {QStringLiteral("enabled"), rule.enabled},
        });
    }
    return QString::fromUtf8(QJsonDocument(array).toJson(QJsonDocument::Compact));
}

QList<Rule> decode(const QString &text)
{
    const QJsonDocument document = QJsonDocument::fromJson(text.toUtf8());
    if (!document.isArray())
        return defaults();
    QList<Rule> rules;
    for (const QJsonValue &value : document.array()) {
        const QJsonObject object = value.toObject();
        Rule rule;
        rule.pattern = object.value(QStringLiteral("pattern")).toString();
        rule.color = QColor(object.value(QStringLiteral("color")).toString());
        rule.caseSensitive = object.value(QStringLiteral("case")).toBool(false);
        rule.enabled = object.value(QStringLiteral("enabled")).toBool(true);
        if (!rule.pattern.isEmpty() && rule.color.isValid())
            rules.append(rule);
    }
    // An empty array is a choice (no rules), not a broken setting.
    return rules;
}

QList<Rule> load()
{
    const QVariant stored = QSettings().value(QLatin1String(kRulesKey));
    return stored.isValid() ? decode(stored.toString()) : defaults();
}

void save(const QList<Rule> &rules)
{
    QSettings().setValue(QLatin1String(kRulesKey), encode(rules));
}

bool enabled()
{
    return QSettings().value(QLatin1String(kEnabledKey), true).toBool();
}

void setEnabled(bool on)
{
    QSettings().setValue(QLatin1String(kEnabledKey), on);
}

QString patternError(const QString &pattern)
{
    if (pattern.isEmpty())
        return QCoreApplication::translate("highlight", "Espressione vuota");
    const QRegularExpression expression(pattern);
    if (!expression.isValid())
        return expression.errorString();
    if (expression.match(QString()).hasMatch())
        return QCoreApplication::translate("highlight",
                                           "L'espressione corrisponde al testo vuoto, quindi a niente");
    return QString();
}

QList<QPair<QRegularExpression, QColor>> compile(const QList<Rule> &rules)
{
    QList<QPair<QRegularExpression, QColor>> compiled;
    for (const Rule &rule : rules) {
        if (!rule.enabled || !rule.color.isValid() || !patternError(rule.pattern).isEmpty())
            continue;
        QRegularExpression expression(rule.pattern,
                                      rule.caseSensitive ? QRegularExpression::NoPatternOption
                                                         : QRegularExpression::CaseInsensitiveOption);
        compiled.append({expression, rule.color});
    }
    return compiled;
}

} // namespace highlight

namespace {

enum Column { EnabledColumn, PatternColumn, ColorColumn, CaseColumn };

QIcon swatch(const QColor &color)
{
    QPixmap pixmap(28, 14);
    pixmap.fill(color);
    return QIcon(pixmap);
}

} // namespace

HighlightDialog::HighlightDialog(const QList<highlight::Rule> &rules, QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle(tr("Regole di evidenziazione"));
    resize(760, 380);
    auto *layout = new QVBoxLayout(this);

    auto *intro = new QLabel(
        tr("Il testo del terminale che corrisponde a un'espressione regolare viene mostrato nel suo "
           "colore, in tutte le sessioni. Dove due regole corrispondono vale quella più in basso. "
           "Esempio: \\bORA-\\d+\\b per gli errori Oracle."),
        this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    table_ = new QTableWidget(0, 4, this);
    table_->setHorizontalHeaderLabels(
        {tr("Attiva"), tr("Espressione regolare"), tr("Colore"), tr("Maiuscole")});
    table_->horizontalHeader()->setSectionResizeMode(PatternColumn, QHeaderView::Stretch);
    for (int column : {EnabledColumn, ColorColumn, CaseColumn})
        table_->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    table_->verticalHeader()->hide();
    table_->setSelectionBehavior(QAbstractItemView::SelectRows);
    table_->setSelectionMode(QAbstractItemView::SingleSelection);
    layout->addWidget(table_, 1);
    connect(table_, &QTableWidget::itemChanged, this, [this](QTableWidgetItem *item) {
        if (item->column() == PatternColumn)
            validateRow(item->row());
    });

    auto *buttonsRow = new QHBoxLayout;
    auto *add = new QPushButton(tr("Aggiungi"), this);
    auto *remove = new QPushButton(tr("Rimuovi"), this);
    auto *up = new QPushButton(tr("Su"), this);
    auto *down = new QPushButton(tr("Giù"), this);
    auto *reset = new QPushButton(tr("Predefinite"), this);
    reset->setToolTip(tr("Torna alle regole per errori, avvisi ed esiti positivi"));
    for (QPushButton *button : {add, remove, up, down})
        buttonsRow->addWidget(button);
    buttonsRow->addStretch(1);
    buttonsRow->addWidget(reset);
    layout->addLayout(buttonsRow);
    connect(add, &QPushButton::clicked, this, [this] {
        addRow({QString(), QColor(0x56, 0x9c, 0xd6)});
        table_->setCurrentCell(table_->rowCount() - 1, PatternColumn);
        table_->editItem(table_->item(table_->rowCount() - 1, PatternColumn));
    });
    connect(remove, &QPushButton::clicked, this, [this] {
        if (table_->currentRow() >= 0)
            table_->removeRow(table_->currentRow());
    });
    connect(up, &QPushButton::clicked, this, [this] { moveRow(-1); });
    connect(down, &QPushButton::clicked, this, [this] { moveRow(1); });
    connect(reset, &QPushButton::clicked, this, [this] { setRules(highlight::defaults()); });

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    connect(box, &QDialogButtonBox::accepted, this, &HighlightDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(box);

    setRules(rules);
}

void HighlightDialog::setRules(const QList<highlight::Rule> &rules)
{
    table_->setRowCount(0);
    for (const highlight::Rule &rule : rules)
        addRow(rule);
}

void HighlightDialog::addRow(const highlight::Rule &rule)
{
    const QSignalBlocker blocker(table_);
    const int row = table_->rowCount();
    table_->insertRow(row);

    auto *enabled = new QTableWidgetItem;
    enabled->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    enabled->setCheckState(rule.enabled ? Qt::Checked : Qt::Unchecked);
    table_->setItem(row, EnabledColumn, enabled);

    auto *pattern = new QTableWidgetItem(rule.pattern);
    pattern->setFont(QFont(QStringLiteral("monospace")));
    table_->setItem(row, PatternColumn, pattern);

    auto *colorButton = new QToolButton(table_);
    colorButton->setAutoRaise(true);
    colorButton->setIcon(swatch(rule.color));
    colorButton->setIconSize(QSize(28, 14));
    colorButton->setProperty("color", rule.color);
    colorButton->setToolTip(tr("Scegli il colore"));
    connect(colorButton, &QToolButton::clicked, this, [this, colorButton] {
        const QColor chosen = QColorDialog::getColor(colorButton->property("color").value<QColor>(),
                                                     this, tr("Colore dell'evidenziazione"));
        if (chosen.isValid()) {
            colorButton->setProperty("color", chosen);
            colorButton->setIcon(swatch(chosen));
        }
    });
    table_->setCellWidget(row, ColorColumn, colorButton);

    auto *caseItem = new QTableWidgetItem;
    caseItem->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled | Qt::ItemIsSelectable);
    caseItem->setCheckState(rule.caseSensitive ? Qt::Checked : Qt::Unchecked);
    caseItem->setToolTip(tr("Distingui maiuscole e minuscole"));
    table_->setItem(row, CaseColumn, caseItem);

    validateRow(row);
}

void HighlightDialog::validateRow(int row)
{
    QTableWidgetItem *pattern = table_->item(row, PatternColumn);
    if (!pattern)
        return;
    const QString error = highlight::patternError(pattern->text());
    const QSignalBlocker blocker(table_);
    pattern->setForeground(error.isEmpty() || pattern->text().isEmpty()
                               ? palette().color(QPalette::Text)
                               : QColor(0xe5, 0x53, 0x4b));
    pattern->setToolTip(error.isEmpty() ? QString() : error);
}

void HighlightDialog::moveRow(int delta)
{
    const int row = table_->currentRow();
    const int target = row + delta;
    if (row < 0 || target < 0 || target >= table_->rowCount())
        return;
    QList<highlight::Rule> all = rules();
    all.move(row, target);
    setRules(all);
    table_->setCurrentCell(target, PatternColumn);
}

QList<highlight::Rule> HighlightDialog::rules() const
{
    QList<highlight::Rule> result;
    for (int row = 0; row < table_->rowCount(); ++row) {
        highlight::Rule rule;
        rule.enabled = table_->item(row, EnabledColumn)->checkState() == Qt::Checked;
        rule.pattern = table_->item(row, PatternColumn)->text().trimmed();
        rule.color = table_->cellWidget(row, ColorColumn)->property("color").value<QColor>();
        rule.caseSensitive = table_->item(row, CaseColumn)->checkState() == Qt::Checked;
        result.append(rule);
    }
    return result;
}

void HighlightDialog::accept()
{
    for (int row = 0; row < table_->rowCount(); ++row) {
        const QString pattern = table_->item(row, PatternColumn)->text().trimmed();
        if (pattern.isEmpty())
            continue; // empty rows are dropped
        const QString error = highlight::patternError(pattern);
        if (!error.isEmpty()) {
            table_->setCurrentCell(row, PatternColumn);
            QMessageBox::warning(this, windowTitle(),
                                 tr("L'espressione alla riga %1 non è valida: %2").arg(row + 1).arg(error));
            return;
        }
    }
    QDialog::accept();
}
