#include "localshells.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QSet>
#include <QSettings>
#include <QStandardPaths>

namespace localshells {

namespace {

QString tr(const char *text)
{
    return QCoreApplication::translate("localshells", text);
}

const QString kSettingKey = QStringLiteral("terminal/localShell");

QString firstExisting(const QStringList &candidates)
{
    for (const QString &path : candidates) {
        if (!path.isEmpty() && QFileInfo(path).isFile())
            return QDir::toNativeSeparators(path);
    }
    return QString();
}

QVector<Shell> detect()
{
    QVector<Shell> shells;
#ifdef _WIN32
    const QString systemRoot = qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"));
    const QString system32 = systemRoot + QStringLiteral("\\System32\\");
    const QString programFiles = qEnvironmentVariable("ProgramFiles", QStringLiteral("C:\\Program Files"));

    const QString cmd = firstExisting({qEnvironmentVariable("COMSPEC"), system32 + QStringLiteral("cmd.exe")});
    if (!cmd.isEmpty())
        shells.append({QStringLiteral("cmd"), tr("Prompt dei comandi"), cmd, {}});

    const QString powershell =
        firstExisting({system32 + QStringLiteral("WindowsPowerShell\\v1.0\\powershell.exe")});
    if (!powershell.isEmpty())
        shells.append({QStringLiteral("powershell"), tr("Windows PowerShell"), powershell,
                       {QStringLiteral("-NoLogo")}});

    const QString pwsh = firstExisting({QStandardPaths::findExecutable(QStringLiteral("pwsh")),
                                        programFiles + QStringLiteral("\\PowerShell\\7\\pwsh.exe")});
    if (!pwsh.isEmpty())
        shells.append({QStringLiteral("pwsh"), tr("PowerShell 7"), pwsh, {QStringLiteral("-NoLogo")}});

    const QString wsl = firstExisting({system32 + QStringLiteral("wsl.exe")});
    if (!wsl.isEmpty()) {
        QProcess list;
        list.start(wsl, {QStringLiteral("--list"), QStringLiteral("--quiet")});
        if (list.waitForFinished(4000) && list.exitStatus() == QProcess::NormalExit
            && list.exitCode() == 0) {
            for (const QString &distribution : parseWslList(list.readAllStandardOutput())) {
                shells.append({QStringLiteral("wsl:") + distribution,
                               tr("WSL: %1").arg(distribution), wsl,
                               {QStringLiteral("-d"), distribution, QStringLiteral("--cd"),
                                QStringLiteral("~")}});
            }
        } else {
            list.kill();
            list.waitForFinished(1000);
        }
    }

    const QString gitBash = firstExisting(
        {programFiles + QStringLiteral("\\Git\\bin\\bash.exe"),
         qEnvironmentVariable("ProgramFiles(x86)") + QStringLiteral("\\Git\\bin\\bash.exe"),
         qEnvironmentVariable("LOCALAPPDATA") + QStringLiteral("\\Programs\\Git\\bin\\bash.exe")});
    if (!gitBash.isEmpty())
        shells.append({QStringLiteral("gitbash"), tr("Git Bash"), gitBash,
                       {QStringLiteral("--login"), QStringLiteral("-i")}});
#else
    QStringList paths;
    const QString login = qEnvironmentVariable("SHELL");
    if (!login.isEmpty())
        paths << login;
    QFile etcShells(QStringLiteral("/etc/shells"));
    if (etcShells.open(QIODevice::ReadOnly))
        paths << parseEtcShells(etcShells.readAll());
    paths << QStringLiteral("/bin/sh");

    QSet<QString> seen;
    for (const QString &path : std::as_const(paths)) {
        const QFileInfo info(path);
        const QString real = info.canonicalFilePath();
        if (!info.isExecutable() || real.isEmpty() || seen.contains(real))
            continue;
        seen.insert(real);
        // The login shell first, named as the user knows it.
        shells.append({path, info.fileName(), path, {}});
    }
#endif
    return shells;
}

} // namespace

#ifdef _WIN32
QStringList parseWslList(const QByteArray &output)
{
    // wsl.exe writes UTF-16LE unless WSL_UTF8=1 is set.
    const QString text = output.contains('\0')
                             ? QString::fromUtf16(reinterpret_cast<const char16_t *>(output.constData()),
                                                  output.size() / 2)
                             : QString::fromUtf8(output);
    QStringList names;
    for (QString line : text.split(QLatin1Char('\n'))) {
        line = line.trimmed();
        if (line.startsWith(QChar(0xFEFF)))
            line.remove(0, 1);
        line.remove(QChar(0));
        if (line.isEmpty() || line.startsWith(QLatin1String("docker-desktop"))
            || names.contains(line))
            continue;
        names << line;
    }
    return names;
}
#else
QStringList parseEtcShells(const QByteArray &contents)
{
    QStringList paths;
    for (const QByteArray &raw : contents.split('\n')) {
        const QString line = QString::fromLocal8Bit(raw).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#')) || line.endsWith(QLatin1String("nologin"))
            || line.endsWith(QLatin1String("/false")))
            continue;
        paths << line;
    }
    return paths;
}
#endif

const QVector<Shell> &available(bool refresh)
{
    static QVector<Shell> shells;
    static bool detected = false;
    if (!detected || refresh) {
        shells = detect();
        detected = true;
    }
    return shells;
}

Shell find(const QString &id)
{
    for (const Shell &shell : available()) {
        if (shell.id == id)
            return shell;
    }
    return defaultShell();
}

Shell defaultShell()
{
    const QVector<Shell> &shells = available();
    const QString id = QSettings().value(kSettingKey).toString();
    for (const Shell &shell : shells) {
        if (shell.id == id)
            return shell;
    }
    if (!shells.isEmpty())
        return shells.first();
#ifdef _WIN32
    return {QStringLiteral("cmd"), tr("Prompt dei comandi"),
            qEnvironmentVariable("COMSPEC", QStringLiteral("cmd.exe")), {}};
#else
    return {QStringLiteral("/bin/sh"), QStringLiteral("sh"), QStringLiteral("/bin/sh"), {}};
#endif
}

void setDefaultShellId(const QString &id)
{
    QSettings().setValue(kSettingKey, id);
}

} // namespace localshells
