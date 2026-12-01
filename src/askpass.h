#pragma once

#include <QString>

class QApplication;

// The SSH_ASKPASS helper: OpenSSH runs this executable once per prompt with
// the prompt text as argument, and reads the answer from its stdout.
namespace askpass {

enum class PromptKind {
    Passphrase, // "Enter passphrase for key '...':"
    Password,   // "user@host's password:", "(user@host) Password:"
    Otp,        // verification code, one-time password, Duo passcode...
    Other       // anything else the server asks (new password, PIN...)
};

PromptKind classify(const QString &prompt);

// Answers one prompt (host key confirmations are handled by the caller).
// Stored secrets are used once per ssh process; further attempts, OTP codes
// without a stored TOTP secret and unknown prompts are asked in a dialog.
// `setupGui` prepares theme and translations when a dialog is needed.
int run(const QString &prompt, int &argc, char **argv, void (*setupGui)(QApplication &));

} // namespace askpass
