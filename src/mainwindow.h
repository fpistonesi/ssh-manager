#pragma once

#include "externaltools.h"
#include "hostprobe.h"
#include "model.h"
#include "sshcommand.h"
#include "vault.h"

#include <QSystemTrayIcon>

#include <QColor>
#include <QHash>
#include <QIcon>
#include <QPair>
#include <QRegularExpression>
#include <QSet>
#include <QList>
#include <QMainWindow>
#include <QMdiSubWindow>
#include <QPointer>

// Title bar integrated with the ribbon's tab row: Windows (WindowChrome),
// macOS with Qt 6.9+ (MacWindowChrome, needs Qt::ExpandedClientAreaHint) and
// Linux (LinuxWindowChrome, experimental: frameless + compositor move/resize).
#if defined(_WIN32) || defined(Q_OS_LINUX) \
    || (defined(Q_OS_MACOS) && QT_VERSION >= QT_VERSION_CHECK(6, 9, 0))
#define SSHMANAGER_TITLE_BAR 1
#endif

class QAction;
class QDockWidget;
class QKeyEvent;
class QLabel;
class QLineEdit;
class QMdiArea;
class QMdiSubWindow;
class QMenu;
class QSystemTrayIcon;
class QTimer;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;
class DetachedWindow;
class SplitHost;
class WindowChrome;
class MacWindowChrome;
class LinuxWindowChrome;
class FileTransferDialog;
class QStackedWidget;
class QTabWidget;
class SessionView;
class TunnelService;
struct SshPlan;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;
    void showEvent(QShowEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;
#ifdef _WIN32
    // Title bar integrated into the ribbon (WindowChrome).
    bool nativeEvent(const QByteArray &eventType, void *message, qintptr *result) override;
#endif

private:
    enum class SessionLayout { Vertical, Horizontal, Grid };

    void createActions();
    void createDocks();
    // The ribbon's tabs. Built twice: in the top dock and, while the ribbon
    // is collapsed, in the popup that a click on a tab opens; the buttons of
    // both share the same actions.
    QTabWidget *createRibbon(QWidget *parent);
    void createRibbonMenus();
    // Minimum widths against the final style, so labels are never elided.
    void fitRibbonButtons(QTabWidget *ribbon);
    // Collapsed: only the tab row (the title bar with WindowChrome) stays;
    // a click on a tab shows its page in a popup.
    void setRibbonCollapsed(bool collapsed);
    void showRibbonPopup(int index);
    void updateRibbonTabHighlight();
    // Search field, collapse, settings and help on the tab row: inside the
    // integrated title bar, or the ribbon's right corner without it.
    void createRowTools();
    void placeRowTools();
    void showSettings();
    void showShortcuts();
    // The shortcut shown for an action (palette, shortcut list): one that
    // also works in a terminal, where Ctrl+letter goes to the shell.
    static QKeySequence displayedShortcut(const QAction *action);
    void setupResizableHeader(QTreeWidget *view, const QString &key, int firstColumnWidth);

    void rebuildTree(const QString &selectId = QString());
    void setSortByName(bool byName);
    void sortStoreByName();
    void syncStoreFromTree();
    QTreeWidgetItem *addNodeItem(QTreeWidgetItem *parentItem, const Node &node);
    void applyFilter();
    void updateFilterIndicator();
    void updateStatus();
    bool persist();

    void initializeVault();
    void createVault();
    void requestUnlock();
    void finishUnlock(QByteArray payload);
    void lockVault();
    void changeMasterPassword();
    void setAutoLockMinutes(int minutes);
    void cycleSession(int direction);
    void setTabbedView(bool tabbed);
    // F11: the active session alone on the whole screen (no ribbon, docks,
    // status bar or tabs); everything comes back as it was.
    void setFullScreenSession(bool on);
    // Sessions live in an MDI window/tab or, detached, in a DetachedWindow.
    QMdiSubWindow *addSessionSubWindow(SessionView *session);
    QMdiSubWindow *subWindowOf(const SessionView *session) const;
    DetachedWindow *detachedWindowOf(const SessionView *session) const;
    // Split windows (SplitHost): panes side by side or one above the other.
    SplitHost *splitHostOf(const SessionView *session) const;
    void splitSession(SessionView *session, Qt::Orientation orientation);
    void updateSplitWindow(QMdiSubWindow *sub);
    QString sessionWindowTitle(const SessionView *session) const;
    void closeSessionWindow(SessionView *session);
    void closeAllSessionWindows();
    void detachSession(SessionView *session);
    void reattachSession(SessionView *session);
    void refreshActiveSession(bool focusTerminal);
    void arrangeSessions(SessionLayout layout);
    void customizeActiveTerminal();
    void showLogSettings();
    void exportArchive();
    void importArchive();
    void backupArchive();
    void importSshConfig();
    void importPutty();
    void openLocalShell(const QString &shellId); // empty: the default shell
    void rebuildLocalShellMenu();
    void checkX11Server();
    void scheduleAutomaticReconnect(SessionView *session);
    // Open SSH sessions written to the settings (sessionrestore.h) whenever
    // they change; offered for reopening after the next unlock.
    void rememberOpenSessions();
    void offerSessionRestore();
    // SFTP plan for a saved connection (credentials resolved, then wiped).
    bool prepareSftp(const QString &id, Connection *effective, SftpPlan *plan, QString *error);
    void updateFilesPanel();
    void closeFilePanels(bool all);
    // Automatic backups of the vault file (vaultbackup.h); `force` ignores
    // the once-a-day limit.
    void backupVault(bool force);
    void showBackups();
    void restoreBackup(const QString &path);
    // Selection dialog, merge and summary shared by every import source.
    void importConnections(const QString &title, const ConnectionStore &imported,
                           const QStringList &warnings);
    void exportSshConfig();
    void generateKey(const QString &id);
    // `publicKeyPath` empty: ask which key. Returns true when the key is on
    // the host. `offerSwitch`: then propose to log in with that key.
    bool copyPublicKey(const QString &id, const QString &publicKeyPath = QString(),
                       bool offerSwitch = true);
    void applyLockedState();
    void armAutoLock();
    void loadSettings();

    bool resolveConnection(const QString &id, Connection *effective, QVector<Connection> *chain);
    // `tmuxSession`: reattach to this tmux session (Reconnect); empty picks a
    // free name when the connection uses tmux.
    void openConnection(const QString &id, const QString &tmuxSession = QString());
    QString freeTmuxName(const Connection &connection) const;
    // "Terminate the tmux session": kill it on the server, then close the window.
    void killTmuxSession(SessionView *session);
    void openLocalTerminal();
    void showQuickPalette();
    void connectQuick(const QString &target);
    void rememberRecentConnection(const QString &id);
    void rememberQuickTarget(const QString &target);
    void transferFiles();
    void startSession(const Connection &connection, const SshPlan &plan);
    void newConnection(const QString &folderId);
    void newFolder(const QString &parentId);
    void editConnection(const QString &id);
    void renameNode(const QString &id);
    void deleteNode(const QString &id);
    void duplicateConnection(const QString &id);

    void forwardKey(SessionView *from, QKeyEvent *event);
    void forwardPaste(SessionView *from, const QString &text);
    void updateBroadcastState();
    void updateSessionAction();
    void updateNodeActions();
    void updateTransferAction();
    void toggleFavorite(bool favorite);
    void rebuildSessionList();
    void createCommandDocks();
    void rebuildSnippetList();
    void rebuildHistoryList();
    void recordCommand(SessionView *session, const QString &command);
    // Sends text to the active session, or to every session included in the
    // broadcast; asks custom ${variables} first.
    void sendCommand(const QString &text, bool execute, bool toBroadcast, const QString &title);
    void newSnippet(const Snippet &prefill);
    void editSnippet(const QString &id);
    void rebuildTunnelList();
    void refreshTunnelStatus();
    SessionView *tunnelRowSession(QTreeWidgetItem *item) const;
    TunnelService *tunnelRowService(QTreeWidgetItem *item) const;
    TunnelService *tunnelServiceFor(const QString &connectionId) const;
    // `interactive`: from a user action (raises the Tunnels panel, errors in a
    // dialog); otherwise errors go to the status bar and a notification.
    void startTunnelService(const QString &id, bool interactive = true);
    // Connections marked "start tunnels when the app opens", once per run.
    void startAutomaticTunnels();
    void stopTunnelService(TunnelService *service);
    void handleTunnelServiceState(TunnelService *service);
    void handleHostKeyChanged(const QString &hostName, const QString &newFingerprint,
                              const QString &connectionId, SessionView *session,
                              TunnelService *service);
    void showKnownHosts(const QString &filter = QString());

    void saveLayout();
    void resetLayout();
    void applyAppStyle();
    QIcon layoutIcon(int kind) const;
    void refreshThemedIcons();
    void setTheme(const QString &theme);
    void setLanguage(const QString &language);
    void refreshThemeDependentUi();
    void updateSessionAttention(SessionView *session);

    SshPlan commandPlan(const QString &id);
    QStringList selectedHostIds() const;
    void runBatch();
    void showHostHealth(const QString &id);
    void runExternalTool(const ExternalTool &tool, const QString &id);
    void setExtraColumnVisible(int column, bool visible);

    void handleSessionEnded(SessionView *session, const QString &reason, bool unexpected);
    void reconnectSession(SessionView *old);
    void notify(const QString &title, const QString &body, QSystemTrayIcon::MessageIcon icon);
    void applyReachability(QTreeWidgetItem *item);
    void checkReachability(const QString &onlyId = QString());
    void setReachabilityEnabled(bool enabled);

    void createTray();
    void updateTray();
    void rebuildTrayMenu();
    void showFromTray();
    void quitApplication();
    void highlightActiveSession();
    void activateSession(SessionView *session);

    QString selectedId() const;
    SessionView *activeSession() const;
    void showAbout();

    ConnectionStore store_;
    Vault vault_;

    QMdiArea *mdi_ = nullptr;
    QDockWidget *connectionsDock_ = nullptr;
    QTreeWidget *tree_ = nullptr;
    QTreeWidget *sessionList_ = nullptr;
    QDockWidget *sessionDock_ = nullptr;
    QDockWidget *tunnelDock_ = nullptr;
    QTreeWidget *tunnelList_ = nullptr;
    QTimer *tunnelTimer_ = nullptr;
    QList<TunnelService *> tunnelServices_;
    QAction *startTunnelsAction_ = nullptr;
    QAction *knownHostsAction_ = nullptr;
    QAction *newSnippetAction_ = nullptr;
    QAction *resetLayoutAction_ = nullptr;
    QList<QAction *> themeActions_;
    QList<QAction *> languageActions_;
    // Ribbon buttons that only open a menu (not commands: not in the palette).
    QAction *manageMenuAction_ = nullptr;
    QAction *arrangeMenuAction_ = nullptr;
    QAction *panelsMenuAction_ = nullptr;
    QAction *themeMenuAction_ = nullptr;
    QAction *importMenuAction_ = nullptr;
    QAction *exportMenuAction_ = nullptr;
    QAction *backupMenuAction_ = nullptr;
    QAction *settingsAction_ = nullptr;
    QAction *shortcutsAction_ = nullptr;
    QAction *collapseRibbonAction_ = nullptr;
    QTabWidget *ribbon_ = nullptr;
    QDockWidget *ribbonDock_ = nullptr;
    QWidget *rowTools_ = nullptr;
    QToolButton *collapseButton_ = nullptr;
    QWidget *ribbonPopup_ = nullptr;
    QTabWidget *ribbonPopupTabs_ = nullptr;
    // Lock buttons (dock and popup ribbons): Lock, or Unlock while locked.
    QList<QPointer<QToolButton>> lockButtons_;
    QAction *batchAction_ = nullptr;
    QAction *healthAction_ = nullptr;
    QAction *externalToolsAction_ = nullptr;
    QAction *reachabilityAction_ = nullptr;
    QAction *checkReachabilityAction_ = nullptr;
    HostProbe *probe_ = nullptr;
    QTimer *reachabilityTimer_ = nullptr;
    QHash<QString, HostProbe::Result> reachability_; // by connection id
    bool reachabilityEnabled_ = false;
    static constexpr int kReachabilityMinutes = 5;
    // Bump when the set of docks changes in a way old layouts cannot handle.
    static constexpr int kLayoutVersion = 1;
    QByteArray defaultLayout_;
    bool defaultLayoutCaptured_ = false;
    QDockWidget *snippetDock_ = nullptr;
    QTreeWidget *snippetList_ = nullptr;
    QLineEdit *snippetFilter_ = nullptr;
    QDockWidget *historyDock_ = nullptr;
    QDockWidget *filesDock_ = nullptr;
    QStackedWidget *filesStack_ = nullptr;
    QLabel *filesPlaceholder_ = nullptr;
    QHash<QString, FileTransferDialog *> filePanels_; // by connection id
    QTreeWidget *historyList_ = nullptr;
    QString historyConnectionId_;
    QTimer *historySaveTimer_ = nullptr;
    QHash<QString, QString> snippetValues_; // last values of custom variables
    // Last state seen per service, to notify transitions (drop, recovery).
    QHash<TunnelService *, int> serviceStates_;
    QSet<TunnelService *> droppedServices_;

    QSystemTrayIcon *tray_ = nullptr;
    QMenu *trayMenu_ = nullptr;
    QIcon appIcon_;
    bool keepInTray_ = true;
    bool trayHintShown_ = false;
    bool quitting_ = false;
    bool automaticTunnelsStarted_ = false;
    QLineEdit *filter_ = nullptr;
    QToolButton *filterButton_ = nullptr;
    QIcon filterIcon_;
    QLabel *statusInfo_ = nullptr;
    QHash<QString, QTreeWidgetItem *> itemById_;
    QList<SessionView *> sessions_;

    QAction *unlockAction_ = nullptr;
    QAction *lockAction_ = nullptr;
    QAction *changePasswordAction_ = nullptr;
    QAction *newConnectionAction_ = nullptr;
    QAction *newFolderAction_ = nullptr;
    QAction *connectAction_ = nullptr;
    QAction *localTerminalAction_ = nullptr;
    QAction *quickAction_ = nullptr;
    QAction *editAction_ = nullptr;
    QAction *deleteAction_ = nullptr;
    QAction *duplicateAction_ = nullptr;
    QAction *renameAction_ = nullptr;
    QAction *saveAction_ = nullptr;
    QAction *exportAction_ = nullptr;
    QAction *importAction_ = nullptr;
    QAction *backupAction_ = nullptr;
    QAction *importSshConfigAction_ = nullptr;
    QAction *importPuttyAction_ = nullptr;
    QMenu *localShellMenu_ = nullptr;
    QAction *backupsAction_ = nullptr;
    QAction *autoReconnectAction_ = nullptr;
    QAction *offerRestoreAction_ = nullptr;
    QAction *monitorAction_ = nullptr;
    QAction *credentialAuditAction_ = nullptr;
    QAction *highlightAction_ = nullptr;
    QAction *highlightRulesAction_ = nullptr;
    QList<QPair<QRegularExpression, QColor>> highlightCompiled_; // empty: off
    void refreshHighlightRules();
    QString monitorUnavailableReason(const Connection &connection,
                                     const QVector<Connection> &chain) const;
    void attachMonitor(SessionView *session);
    // The record of open sessions is left alone until it has been offered
    // after an unlock, and while every window closes (lock, quit).
    bool sessionRecordFrozen_ = true;
    QString sessionRecord_; // last value written, to skip identical writes
    QAction *exportSshConfigAction_ = nullptr;
    QAction *generateKeyAction_ = nullptr;
    QAction *copyKeyAction_ = nullptr;
    QAction *quitAction_ = nullptr;
    QAction *broadcastAction_ = nullptr;
    QAction *includeAction_ = nullptr;
    QAction *terminalAction_ = nullptr;
    QAction *recordAction_ = nullptr;
    QAction *saveOutputAction_ = nullptr;
    QAction *logSettingsAction_ = nullptr;
    QAction *transferAction_ = nullptr;
    QAction *favoriteAction_ = nullptr;
    QAction *favoritesOnlyAction_ = nullptr;
    QAction *closeSessionAction_ = nullptr;
    QAction *closeAllAction_ = nullptr;
    QAction *tileAction_ = nullptr;
    QAction *tileVerticalAction_ = nullptr;
    QAction *tileHorizontalAction_ = nullptr;
    QAction *gridAction_ = nullptr;
    QAction *cascadeAction_ = nullptr;
    QAction *tabbedViewAction_ = nullptr;
    QAction *maximizeSessionAction_ = nullptr;
    QAction *fullScreenAction_ = nullptr;
    QAction *detachAction_ = nullptr;
    QAction *splitRightAction_ = nullptr;
    QAction *splitDownAction_ = nullptr;
    QAction *sortManualAction_ = nullptr;
    QAction *sortNameAction_ = nullptr;
    QAction *sortStoreAction_ = nullptr;
    // Every command of the window, for the Ctrl+K palette and the shortcuts:
    // the action and a group shown before its text ("Lingua: ", "Pannello "...).
    QList<QPair<QAction *, QString>> allCommands() const;
    // The detached session used last: the ribbon acts on it until a session
    // of the main area is clicked or chosen.
    QPointer<SessionView> lastDetached_;
    void forgetDetachedFocus();
    bool fullScreen_ = false;
    QByteArray fullScreenDocks_;              // dock layout before F11
    Qt::WindowStates fullScreenWindowState_;  // maximized or not before F11
    struct SubWindowState {
        QPointer<QMdiSubWindow> window;
        Qt::WindowFlags flags;
        Qt::WindowStates states;
    };
    QList<SubWindowState> fullScreenWindows_; // MDI windows before F11 (frame, maximized...)
    bool fullScreenStatusBar_ = true;
#ifdef _WIN32
    WindowChrome *chrome_ = nullptr;
#endif
#if defined(Q_OS_MACOS) && defined(SSHMANAGER_TITLE_BAR)
    MacWindowChrome *macChrome_ = nullptr;
#endif
#ifdef Q_OS_LINUX
    LinuxWindowChrome *linuxChrome_ = nullptr;
#endif
#ifdef SSHMANAGER_TITLE_BAR
    QAction *titleBarAction_ = nullptr;
#endif
    QAction *restoreSessionAction_ = nullptr;
    QAction *previousSessionAction_ = nullptr;
    QAction *nextSessionAction_ = nullptr;
    QAction *aboutAction_ = nullptr;

    QTimer *autoLockTimer_ = nullptr;
    int autoLockMinutes_ = 15;
    bool favoritesOnly_ = false;
    bool tabbedView_ = false;
    bool sortByName_ = false; // alphabetical view instead of the stored order
    QString tagFilter_;
    bool locked_ = true;
    int unnamedCounter_ = 0;
};
