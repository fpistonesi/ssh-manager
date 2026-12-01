#pragma once

#include <QPointer>
#include <QWidget>

class QVBoxLayout;
class SessionView;

// A session moved out of the main window into its own top-level window (a
// second monitor, say). The session keeps running: ssh is not restarted.
// Closing the window closes the session, as closing its MDI window does;
// "Reattach" moves it back. Position, size and screen are remembered per
// connection.
class DetachedWindow : public QWidget {
    Q_OBJECT

public:
    explicit DetachedWindow(SessionView *session);

    SessionView *session() const { return session_; }
    // Takes the session out (to reattach it or to replace it); the window is
    // then empty and can be deleted without ending anything.
    SessionView *takeSession();
    // Puts `session` in the window (after Reconnect).
    void setSession(SessionView *session);
    void setTitle(const QString &title);
    // Geometry for the connection in the settings (detached/<id>).
    void saveGeometryForConnection() const;
    void restoreGeometryForConnection();

signals:
    // The window became the active one: its session is now the active one.
    void activated(DetachedWindow *self);

protected:
    void changeEvent(QEvent *event) override;
    void closeEvent(QCloseEvent *event) override;

private:
    QPointer<SessionView> session_;
    QVBoxLayout *layout_ = nullptr;
};
