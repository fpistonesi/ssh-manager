#include "totp.h"

#include "crypto.h"

#include <QUrl>
#include <QUrlQuery>

#include <openssl/evp.h>

namespace totp {

namespace {

QString normalizedAlgorithm(const QString &name)
{
    const QString upper = name.trimmed().toUpper().remove(QLatin1Char('-'));
    if (upper == QLatin1String("SHA1") || upper == QLatin1String("SHA256")
        || upper == QLatin1String("SHA512"))
        return upper;
    return QString();
}

QString cleanSecret(const QString &text)
{
    QString out;
    out.reserve(text.size());
    for (const QChar c : text) {
        if (c.isSpace() || c == QLatin1Char('-') || c == QLatin1Char('='))
            continue;
        out.append(c.toUpper());
    }
    return out;
}

} // namespace

QByteArray base32Decode(const QString &text, bool *ok)
{
    const QString clean = cleanSecret(text);
    QByteArray out;
    quint32 buffer = 0;
    int bits = 0;
    for (const QChar c : clean) {
        int value;
        const ushort u = c.unicode();
        if (u >= 'A' && u <= 'Z')
            value = u - 'A';
        else if (u >= '2' && u <= '7')
            value = u - '2' + 26;
        else {
            if (ok)
                *ok = false;
            return QByteArray();
        }
        buffer = (buffer << 5) | quint32(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.append(char((buffer >> bits) & 0xFF));
        }
    }
    if (ok)
        *ok = !out.isEmpty();
    return out;
}

bool parse(const QString &input, Settings *settings, QString *error)
{
    const QString trimmed = input.trimmed();
    Settings result = *settings;

    if (trimmed.startsWith(QLatin1String("otpauth://"), Qt::CaseInsensitive)) {
        const QUrl url(trimmed);
        if (!url.isValid() || url.host().compare(QLatin1String("totp"), Qt::CaseInsensitive) != 0) {
            if (error)
                *error = QStringLiteral("totp-uri");
            return false;
        }
        const QUrlQuery query(url);
        result.secret = query.queryItemValue(QStringLiteral("secret"), QUrl::FullyDecoded);
        if (query.hasQueryItem(QStringLiteral("digits")))
            result.digits = query.queryItemValue(QStringLiteral("digits")).toInt();
        if (query.hasQueryItem(QStringLiteral("period")))
            result.period = query.queryItemValue(QStringLiteral("period")).toInt();
        if (query.hasQueryItem(QStringLiteral("algorithm")))
            result.algorithm = normalizedAlgorithm(query.queryItemValue(QStringLiteral("algorithm")));
    } else {
        result.secret = trimmed;
    }

    result.secret = cleanSecret(result.secret);
    bool ok = false;
    QByteArray key = base32Decode(result.secret, &ok);
    crypto::cleanse(key);
    if (!ok) {
        if (error)
            *error = QStringLiteral("secret");
        return false;
    }
    if (result.digits < 6 || result.digits > 8 || result.period < 10 || result.period > 300
        || normalizedAlgorithm(result.algorithm).isEmpty()) {
        if (error)
            *error = QStringLiteral("parameters");
        return false;
    }
    result.algorithm = normalizedAlgorithm(result.algorithm);
    *settings = result;
    return true;
}

QString code(const Settings &settings, qint64 unixTime)
{
    const QString algorithm = normalizedAlgorithm(settings.algorithm);
    if (algorithm.isEmpty() || settings.digits < 6 || settings.digits > 8 || settings.period <= 0)
        return QString();
    bool ok = false;
    QByteArray key = base32Decode(settings.secret, &ok);
    if (!ok)
        return QString();

    quint64 counter = quint64(unixTime < 0 ? 0 : unixTime) / quint64(settings.period);
    unsigned char message[8];
    for (int i = 7; i >= 0; --i) {
        message[i] = static_cast<unsigned char>(counter & 0xFF);
        counter >>= 8;
    }

    unsigned char mac[EVP_MAX_MD_SIZE];
    size_t macLength = 0;
    const QByteArray digest = algorithm.toLatin1();
    const unsigned char *result =
        EVP_Q_mac(nullptr, "HMAC", nullptr, digest.constData(), nullptr,
                  reinterpret_cast<const unsigned char *>(key.constData()), size_t(key.size()),
                  message, sizeof(message), mac, sizeof(mac), &macLength);
    crypto::cleanse(key);
    if (!result || macLength < 20)
        return QString();

    // Dynamic truncation (RFC 4226, 5.3).
    const int offset = mac[macLength - 1] & 0x0F;
    const quint32 binary = (quint32(mac[offset] & 0x7F) << 24) | (quint32(mac[offset + 1]) << 16)
                           | (quint32(mac[offset + 2]) << 8) | quint32(mac[offset + 3]);
    quint32 modulo = 1;
    for (int i = 0; i < settings.digits; ++i)
        modulo *= 10;
    return QStringLiteral("%1").arg(binary % modulo, settings.digits, 10, QLatin1Char('0'));
}

int secondsLeft(const Settings &settings, qint64 unixTime)
{
    if (settings.period <= 0)
        return 0;
    return settings.period - int(unixTime % settings.period);
}

} // namespace totp
