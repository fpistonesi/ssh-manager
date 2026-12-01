#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QVector>

enum class AuthType { Password = 0, KeyFile = 1, Agent = 2 };

// Second authentication factor asked by the server (keyboard-interactive):
//  - None:   no extra step expected (unknown prompts are still asked);
//  - Prompt: the user types the code when the server asks for it;
//  - Totp:   the code is generated from the secret stored in the vault.
enum class OtpMode { None = 0, Prompt = 1, Totp = 2 };

// Per-connection terminal appearance. Defaults match the classic look.
struct TerminalProfile {
    // A qtermwidget scheme name, or "auto": follows the app's light/dark theme.
    QString colorScheme = QStringLiteral("auto");
    QString fontFamily;  // empty: system fixed-width font
    int fontSize = 10;
    int cursorShape = 0;  // 0 block, 1 underline, 2 I-beam
    int historySize = 20000;
    int opacityPercent = 100;
    int margin = 4;
    bool blinkCursor = false;
};

// Port forwarding kinds. The fields keep their "local side / remote side"
// meaning for every kind:
//  - Local   (-L): listen on localAddress:localPort, connect to
//                  remoteHost:remotePort from the server;
//  - Remote  (-R): listen on the server at [remoteHost:]remotePort (remoteHost
//                  is the bind address there), connect to
//                  localAddress:localPort from this machine;
//  - Dynamic (-D): SOCKS proxy on localAddress:localPort; remote fields unused.
enum class TunnelType { Local, Remote, Dynamic };

struct TunnelConfig {
    TunnelType type = TunnelType::Local;
    QString localAddress = QStringLiteral("127.0.0.1");
    quint16 localPort = 8080;
    QString remoteHost = QStringLiteral("127.0.0.1");
    quint16 remotePort = 80;
    bool enabled = true;
};

// Per-connection ssh client options (see sshcommand.cpp for where each one
// applies: terminal, tunnels, commands, file transfer).
struct SshOptions {
    enum class X11 { Off = 0, Untrusted = 1, Trusted = 2 }; // -X / -Y
    bool compression = false;   // -C
    bool forwardAgent = false;  // -A
    X11 x11 = X11::Off;
    int keepAliveSeconds = 30;  // ServerAliveInterval, 0 = off
    // Extra "Key=value" options; checked by sshoptions::validate().
    QStringList extra;

    bool isDefault() const
    {
        return !compression && !forwardAgent && x11 == X11::Off && keepAliveSeconds == 30
               && extra.isEmpty();
    }
};

struct Connection {
    QString id;
    QString name;
    QString host;
    quint16 port = 22;
    QString user;
    AuthType auth = AuthType::Password;

    QByteArray password;    // wipeable, encrypted inside the vault
    // When the stored password was last set (credential audit); invalid
    // for passwords saved before this was recorded.
    QDateTime passwordChanged;
    QByteArray passphrase;  // wipeable, encrypted inside the vault
    QByteArray privateKey;  // imported key material, encrypted inside the vault
    QString keyName;        // original file name, for display
    QString keyPath;        // external key file, used when no key is embedded

    OtpMode otp = OtpMode::None;
    QByteArray totpSecret;  // Base32 text, wipeable, encrypted inside the vault
    int totpDigits = 6;
    int totpPeriod = 30;
    QString totpAlgorithm = QStringLiteral("SHA1");

    QString jumpId;
    QString notes;
    bool favorite = false;
    // Offered in the "go through" list of the other connections.
    bool jumpHost = false;
    QStringList tags;
    SshOptions ssh;
    QVector<TunnelConfig> tunnels;
    // Start the enabled tunnels as a background service when the vault is
    // first unlocked.
    bool autoStartTunnels = false;
    TerminalProfile terminal;
    // Run on the server when the session opens, then an interactive shell.
    QString startupCommand;
    // Write every session of this connection to a text log (see SessionLog).
    bool logSession = false;
    // Run the session inside tmux on the server, so it survives disconnections.
    bool useTmux = false;
    // Set PROMPT_COMMAND in the remote bash so that it reports its folder
    // (OSC 7) and the Files panel can follow it.
    bool followDirectory = false;
    // Transient: the tmux session this terminal attaches to ("sshm-web"),
    // kept by Reconnect; never saved.
    QString tmuxSession;
    // Remote folders bookmarked in the file transfer window.
    QStringList remoteBookmarks;
    bool local = false;  // transient local shell, never saved in the vault

    QString displayName() const { return name.isEmpty() ? host : name; }
    QString target() const
    {
        if (local)
            return QStringLiteral("locale");
        return user + QLatin1Char('@') + host + QLatin1Char(':') + QString::number(port);
    }

    void clearSensitive();
};

// A reusable command. ${host}, ${user}, ${port} and ${name} are filled in
// from the target session; any other ${variable} is asked when sending.
struct Snippet {
    QString id;
    QString name;
    QString command;
    QString description;
    bool runImmediately = true; // send Enter after the text
};

struct Node {
    enum class Kind { Folder, Host };

    Kind kind = Kind::Folder;
    QString id;
    QString name;
    bool expanded = true;
    QVector<Node> children;
    Connection conn;
};

class ConnectionStore {
public:
    ConnectionStore();

    Node root;
    QVector<Snippet> snippets;
    // Commands typed per connection id, most recent first.
    QHash<QString, QStringList> history;
    static constexpr int kHistoryLimit = 200;

    void reset();
    void addHistory(const QString &connectionId, const QString &command);
    Snippet *findSnippet(const QString &id);

    // Plaintext JSON of the whole store; only ever handed to the encrypted vault.
    QJsonObject toJson() const;
    bool fromJson(const QJsonObject &document, QString *error);

    // Reads a pre-vault connections.json (secrets encrypted with the old local
    // key) and keeps the decrypted data in memory for migration.
    bool loadLegacyFile(const QString &path, QString *error);

    void clearSensitive();

    Node *findNode(const QString &id);
    const Node *findNode(const QString &id) const;
    Node *findFolder(const QString &id);
    Node *parentOf(const QString &id);
    Connection *findConnection(const QString &id);
    const Connection *findConnection(const QString &id) const;

    QString folderPath(const QString &folderId) const;
    void collectConnections(QVector<const Connection *> &out) const;

    // Sets the jump host flag on every connection another one goes through
    // (archives written before the flag existed, ~/.ssh/config imports).
    void markReferencedJumpHosts();

    static QString newId();
};
