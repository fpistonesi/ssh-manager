#pragma once

#include <QColor>
#include <QDialog>
#include <QList>
#include <QPair>
#include <QRegularExpression>
#include <QString>

class QTableWidget;

// Keyword highlighting in the terminal (qtermwidget patch 0005): regular
// expression -> colour, for every session. Rules live in the settings
// ("highlight/rules", JSON) and start from defaults for errors, warnings and
// success messages.
namespace highlight {

struct Rule {
    QString pattern;
    QColor color;
    bool caseSensitive = false;
    bool enabled = true;

    bool operator==(const Rule &other) const
    {
        return pattern == other.pattern && color == other.color
               && caseSensitive == other.caseSensitive && enabled == other.enabled;
    }
};

QList<Rule> defaults();

QString encode(const QList<Rule> &rules);
QList<Rule> decode(const QString &text); // invalid JSON or no rules: defaults

QList<Rule> load();
void save(const QList<Rule> &rules);
bool enabled();          // "highlight/enabled", on by default
void setEnabled(bool on);

// Empty when `pattern` is a usable regular expression; otherwise why not
// (syntax error, or it matches the empty string and so would match nothing).
QString patternError(const QString &pattern);

// The enabled, valid rules, compiled for QTermWidget::setHighlightRules().
QList<QPair<QRegularExpression, QColor>> compile(const QList<Rule> &rules);

} // namespace highlight

// Editor of the rules: pattern, colour, case, on/off; add, remove, reorder
// (later rules win where two match), back to the defaults.
class HighlightDialog : public QDialog {
    Q_OBJECT

public:
    explicit HighlightDialog(const QList<highlight::Rule> &rules, QWidget *parent = nullptr);

    QList<highlight::Rule> rules() const;

protected:
    void accept() override;

private:
    void setRules(const QList<highlight::Rule> &rules);
    void addRow(const highlight::Rule &rule);
    void moveRow(int delta);
    void validateRow(int row);

    QTableWidget *table_ = nullptr;
};
