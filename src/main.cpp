#include "apptheme.h"
#include "askpass.h"
#include "knownhostsdialog.h"
#include "mainwindow.h"
#include "paths.h"
#include "sessionlog.h"

#include <QApplication>
#include <QCoreApplication>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLibraryInfo>
#include <QLocale>
#include <QSettings>
#include <QStringList>
#include <QStyleHints>
#include <QTimer>
#include <QTranslator>

#include <cstdio>
#include <vector>

namespace {

// Names and translations shared by the main window and the askpass dialogs.
void setupApplication(QApplication &app)
{
    QApplication::setApplicationName(QStringLiteral("sshmanager"));
    QApplication::setApplicationDisplayName(QStringLiteral("SSH Manager"));
    QApplication::setOrganizationName(QStringLiteral("sshmanager"));
    // Lets the desktop (Wayland app_id / X11 WM_CLASS) match the window to
    // sshmanager.desktop, so pinning the running window pins the real launcher.
    QApplication::setDesktopFileName(QStringLiteral("sshmanager.desktop"));
#ifdef SSHMANAGER_VERSION
    QApplication::setApplicationVersion(QStringLiteral(SSHMANAGER_VERSION));
#endif

    // Portable mode (vault.db next to the executable): settings go to
    // <folder>/sshmanager/sshmanager.ini instead of the registry or ~/.config.
    if (paths::isPortable()) {
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, paths::portableDir());
    }

    QSettings settings;
    // Light / dark / system theme, before any window exists (the askpass
    // dialogs share it).
    apptheme::setMode(settings.value(QStringLiteral("view/theme"), QStringLiteral("system")).toString());

    QString language = settings.value(QStringLiteral("ui/language")).toString();
    if (language != QLatin1String("it") && language != QLatin1String("en")) {
        language = QLocale::system().language() == QLocale::Italian
                       ? QStringLiteral("it")
                       : QStringLiteral("en");
    }
    // Qt's own strings (standard buttons, dialogs) follow the same language.
    // windeployqt merges them into qt_<lang>.qm next to the executable; a Qt
    // installation has qtbase_<lang>.qm as well.
    auto *qtTranslator = new QTranslator(&app);
    const QString qtTranslations = QLibraryInfo::path(QLibraryInfo::TranslationsPath);
    if (qtTranslator->load(QStringLiteral("qt_%1").arg(language), qtTranslations)
        || qtTranslator->load(QStringLiteral("qtbase_%1").arg(language), qtTranslations))
        app.installTranslator(qtTranslator);

    auto *translator = new QTranslator(&app);
    if (translator->load(QStringLiteral(":/i18n/sshmanager_%1.qm").arg(language)))
        app.installTranslator(translator);
}

#ifdef _WIN32
// QApplication arguments with the Windows platform option "altgr". Without
// it Qt reports AltGr as Ctrl+Alt, and the terminal turns the characters
// typed with it into Esc and control codes: on an Italian keyboard AltGr+à
// ('#') became Esc+#, AltGr+ò ('@') and AltGr+è ('[') control characters.
// With it AltGr is its own modifier, and left Alt still works as Meta.
// A platform chosen with -platform or QT_QPA_PLATFORM is left alone.
char **withAltGrDetection(int &argc, char **argv)
{
    if (qEnvironmentVariableIsSet("QT_QPA_PLATFORM"))
        return argv;
    for (int i = 1; i < argc; ++i) {
        if (qstrcmp(argv[i], "-platform") == 0)
            return argv;
    }
    static char flag[] = "-platform";
    static char value[] = "windows:altgr";
    static std::vector<char *> arguments;
    arguments.assign(argv, argv + argc);
    arguments.push_back(flag);
    arguments.push_back(value);
    arguments.push_back(nullptr);
    argc += 2;
    return arguments.data();
}
#endif

bool hasAskpassFlag(int argc, char *argv[])
{
    for (int i = 1; i < argc; ++i) {
        if (qstrcmp(argv[i], "--askpass") == 0)
            return true;
    }
    return false;
}

} // namespace

int main(int argc, char *argv[])
{
    // OpenSSH runs SSH_ASKPASS with only the prompt as argument, so the helper
    // mode is also detected through the environment variable we pass to ssh.
    const bool askpassMode =
        hasAskpassFlag(argc, argv)
        || (argc == 2 && !qEnvironmentVariableIsEmpty("SSHMANAGER_ASKPASS_FILE"));

    if (askpassMode) {
        QStringList promptArguments;
        for (int i = 1; i < argc; ++i) {
            if (qstrcmp(argv[i], "--askpass") != 0)
                promptArguments << QString::fromLocal8Bit(argv[i]);
        }
        const QString prompt = promptArguments.join(QLatin1Char(' '));
#ifdef _WIN32
        argv = withAltGrDetection(argc, argv); // '#', '@'... in the askpass fields too
#endif

        // Host key confirmation: show the fingerprint and let the user decide.
        if (isHostKeyPrompt(prompt)) {
            QApplication app(argc, argv);
            setupApplication(app);
            const QByteArray answer = confirmHostKey(prompt) ? "yes\n" : "no\n";
            fwrite(answer.constData(), 1, size_t(answer.size()), stdout);
            fflush(stdout);
            return 0;
        }

        // Passwords, passphrases, one-time codes and other server prompts.
        return askpass::run(prompt, argc, argv, &setupApplication);
    }

#ifdef _WIN32
    argv = withAltGrDetection(argc, argv);
#endif
    QApplication app(argc, argv);
    setupApplication(app);

    MainWindow window;
    window.show();

    // Expired session logs, a little after start-up (setting "Keep logs").
    QTimer::singleShot(5000, &app, [] {
        SessionLog::purgeOld(SessionLog::folder(), SessionLog::retentionDays());
    });

    // Packaging check (packaging/windows/package.ps1): once the event loop
    // runs, write what was loaded and quit. Nothing is saved.
    const QString probe = qEnvironmentVariable("SSHMANAGER_STARTUP_PROBE");
    if (!probe.isEmpty()) {
        QTimer::singleShot(500, &app, [probe] {
            QFile file(probe);
            if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
                const QString qtSample = QCoreApplication::translate("QPlatformTheme", "Cancel");
                file.write(QStringLiteral("started\nqt-translation-sample=%1\nportable=%2\nsettings=%3\n")
                               .arg(qtSample, paths::isPortable() ? QStringLiteral("yes") : QStringLiteral("no"),
                                    QSettings().fileName())
                               .toUtf8());
            }
            QCoreApplication::exit(0);
        });
    }
    return app.exec();
}
