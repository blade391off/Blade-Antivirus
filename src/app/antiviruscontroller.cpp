#include "antiviruscontroller.h"
#include "../database/database_locator.h"
#include "../scanner/scanner.h"
#include "../updater/updater.h"
#include "../protection/canary_protection.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QDirIterator>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDevice>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMutexLocker>
#include <QSaveFile>
#include <QSettings>
#include <QStandardPaths>
#include <QStringList>
#include <QTextStream>
#include <QUrl>
#include <QUuid>

#include <windows.h>
#include <tlhelp32.h>
#include <dpapi.h>
#include <wincrypt.h>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <algorithm>
#include <exception>
#include <filesystem>
#include <string>
#include <vector>

namespace
{
    constexpr int kAutoUpdateIntervalMs = 60 * 60 * 1000; // hourly
    constexpr int kFirstUpdateDelayMs = 30 * 1000;      // let the network come up
    constexpr int kRetryBaseDelayMs = 10 * 60 * 1000;   // doubles per failure

    // Quarantine payload format:
    //   8-byte magic "BLDQDP1\n", then [uint32 LE size][DPAPI blob] per 4 MiB chunk.
    // Every DPAPI call uses CRYPTPROTECT_UI_FORBIDDEN so background threads never
    // block on a system prompt.
    const QByteArray kQuarantineMagic("BLDQDP1\n", 8);
    constexpr qint64 kQuarantineChunkSize = 4 * 1024 * 1024;
    constexpr quint32 kMaxEncryptedChunkSize = 8u * 1024u * 1024u;
    constexpr qint64 kMaxPlaintextBytes = 2LL * 1024 * 1024 * 1024;

    // The updated database lives in the per-user data dir (writable, so the
    // updater works even when the app sits in Program Files). A copy shipped
    // next to the exe is only a fallback until the first update.
    // The current working directory is never used.
    QString dataDir()
    {
        return QString::fromStdWString(
            blade::database::userDatabaseDir().wstring());
    }

    QString findDatabase()
    {
        return QString::fromStdWString(
            blade::database::locateHashes().wstring());
    }

    QString autostartRegistryPath()
    {
        return QStringLiteral(
            "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    }

    QString autostartValueName()
    {
        return QStringLiteral("BladeAntivirus");
    }

    // Normalizes user input (including file:// URLs) without requiring the
    // file to exist: falls back to the absolute cleaned path.
    QString normalizeLocalPath(const QString& input)
    {
        QString p = input.trimmed();
        if (p.isEmpty())
            return {};

        if (p.startsWith(QLatin1String("file:"), Qt::CaseInsensitive)) {
            const QString local = QUrl(p).toLocalFile();
            if (!local.isEmpty())
                p = local;
        }

        const QFileInfo info(p);
        const QString canonical = info.canonicalFilePath();
        if (!canonical.isEmpty())
            return QDir::cleanPath(canonical);

        const QString absolute = info.absoluteFilePath();
        return absolute.isEmpty() ? QString() : QDir::cleanPath(absolute);
    }

    // Cheap non-I/O clean for hot loops (paths from QDirIterator are already absolute).
    QString cleanComparablePath(const QString& path)
    {
        if (path.startsWith(QLatin1String("file:"), Qt::CaseInsensitive)) {
            const QString local = QUrl(path).toLocalFile();
            if (!local.isEmpty())
                return QDir::cleanPath(local);
        }
        return QDir::cleanPath(path);
    }

    // Boundary-aware match: `dir` matches `dir` itself or `dir/...`, never `dir2`.
    bool matchesPathRule(const QString& cleanCandidate, const QString& cleanRule)
    {
        if (cleanRule.isEmpty() || cleanRule == QLatin1String(".") || cleanRule == QLatin1String("/"))
            return false;

        if (cleanCandidate.compare(cleanRule, Qt::CaseInsensitive) == 0)
            return true;

        const QString prefix = cleanRule.endsWith(QLatin1Char('/'))
            ? cleanRule
            : cleanRule + QLatin1Char('/');

        return cleanCandidate.startsWith(prefix, Qt::CaseInsensitive);
    }

    bool isValidSha256Hex(const QString& hash)
    {
        if (hash.size() != 64)
            return false;
        for (const QChar c : hash) {
            const ushort u = c.unicode();
            const bool hex = (u >= '0' && u <= '9')
                || (u >= 'a' && u <= 'f')
                || (u >= 'A' && u <= 'F');
            if (!hex)
                return false;
        }
        return true;
    }

    bool isValidQuarantineId(const QString& id)
    {
        if (id.isEmpty() || id.size() > 64)
            return false;

        bool hasAlnum = false;
        for (const QChar c : id) {
            const ushort u = c.unicode();
            const bool hex = (u >= '0' && u <= '9')
                || (u >= 'a' && u <= 'f')
                || (u >= 'A' && u <= 'F');
            if (hex) {
                hasAlnum = true;
                continue;
            }
            if (u == '-')
                continue;
            return false;
        }
        return hasAlnum;
    }

    bool writeU32LE(QFileDevice& out, quint32 value)
    {
        const char b[4] = {
            static_cast<char>(value & 0xFFu),
            static_cast<char>((value >> 8) & 0xFFu),
            static_cast<char>((value >> 16) & 0xFFu),
            static_cast<char>((value >> 24) & 0xFFu)
        };
        return out.write(b, 4) == 4;
    }

    quint32 readU32LE(const uchar* p)
    {
        return static_cast<quint32>(p[0])
            | (static_cast<quint32>(p[1]) << 8)
            | (static_cast<quint32>(p[2]) << 16)
            | (static_cast<quint32>(p[3]) << 24);
    }

    // DPAPI-encrypts sourcePath into destPath atomically (via QSaveFile) and
    // returns the SHA-256 and plaintext size of the original file.
    bool encryptFileTo(const QString& sourcePath, const QString& destPath,
                       QByteArray& sha256HexOut, qint64& plainSizeOut)
    {
        QFile source(sourcePath);
        if (!source.open(QIODevice::ReadOnly))
            return false;

        QSaveFile dest(destPath);
        if (!dest.open(QIODevice::WriteOnly))
            return false;

        if (dest.write(kQuarantineMagic) != kQuarantineMagic.size())
            return false;

        QCryptographicHash hasher(QCryptographicHash::Sha256);
        qint64 total = 0;

        for (;;) {
            const QByteArray chunk = source.read(kQuarantineChunkSize);
            if (chunk.isEmpty()) {
                if (source.error() != QFileDevice::NoError)
                    return false;
                break;
            }

            hasher.addData(chunk);
            total += chunk.size();

            DATA_BLOB input{};
            input.cbData = static_cast<DWORD>(chunk.size());
            input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(chunk.constData()));

            DATA_BLOB output{};
            if (!CryptProtectData(
                    &input, L"BladeAntivirus quarantine", nullptr, nullptr, nullptr,
                    CRYPTPROTECT_UI_FORBIDDEN, &output))
                return false;

            const bool ok = writeU32LE(dest, output.cbData)
                && dest.write(reinterpret_cast<const char*>(output.pbData),
                              static_cast<qint64>(output.cbData))
                    == static_cast<qint64>(output.cbData);
            LocalFree(output.pbData);

            if (!ok)
                return false;
        }

        if (!dest.commit())
            return false;

        sha256HexOut = hasher.result().toHex();
        plainSizeOut = total;
        return true;
    }

    bool decryptBytesToPlain(const QByteArray& cipher, QByteArray& plainOut)
    {
        DATA_BLOB input{};
        input.cbData = static_cast<DWORD>(cipher.size());
        input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(cipher.constData()));

        DATA_BLOB output{};
        if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                                CRYPTPROTECT_UI_FORBIDDEN, &output))
            return false;

        plainOut = QByteArray(
            reinterpret_cast<const char*>(output.pbData),
            static_cast<qsizetype>(output.cbData));
        LocalFree(output.pbData);
        return true;
    }

    bool decryptFileToBytes(const QString& sourcePath, QByteArray& plainOut)
    {
        plainOut.clear();
        QFile file(sourcePath);
        if (!file.open(QIODevice::ReadOnly))
            return false;

        const QByteArray raw = file.readAll();
        file.close();

        if (raw.isEmpty())
            return false;

        // Legacy whole-file DPAPI format (no framing magic).
        if (!raw.startsWith(kQuarantineMagic))
            return decryptBytesToPlain(raw, plainOut);

        const uchar* data = reinterpret_cast<const uchar*>(raw.constData());
        const qsizetype size = raw.size();
        qsizetype offset = kQuarantineMagic.size();

        while (offset < size) {
            if (offset + 4 > size)
                return false;

            const quint32 cb = readU32LE(data + offset);
            offset += 4;

            if (cb == 0 || cb > kMaxEncryptedChunkSize
                || static_cast<qint64>(offset) + cb > size)
                return false;

            if (plainOut.size() + static_cast<qint64>(cb) > kMaxPlaintextBytes)
                return false;

            QByteArray plainChunk;
            if (!decryptBytesToPlain(
                    QByteArray(reinterpret_cast<const char*>(data + offset),
                               static_cast<qsizetype>(cb)),
                    plainChunk))
                return false;

            plainOut.append(plainChunk);
            offset += static_cast<qsizetype>(cb);
        }

        return true;
    }

    bool forceRemoveFile(const QString& path)
    {
        const QString native = QDir::toNativeSeparators(path);
        SetFileAttributesW(
            reinterpret_cast<LPCWSTR>(native.utf16()), FILE_ATTRIBUTE_NORMAL);
        return QFile::remove(path);
    }

    int removeMatching(QStringList& list, const QString& value)
    {
        const QString clean = normalizeLocalPath(value);
        int removed = 0;
        for (int i = list.size() - 1; i >= 0; --i) {
            if (list[i].compare(value, Qt::CaseInsensitive) == 0
                || (!clean.isEmpty()
                    && list[i].compare(clean, Qt::CaseInsensitive) == 0)) {
                list.removeAt(i);
                ++removed;
            }
        }
        return removed;
    }

    // Lowers CPU, I/O and memory priority of the calling thread so scans and
    // updates do not slow the machine down. Restored on scope exit.
    class BackgroundMode
    {
    public:
        BackgroundMode()
            : m_active(SetThreadPriority(
                  GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0)
        {
        }

        ~BackgroundMode()
        {
            if (m_active) {
                SetThreadPriority(
                    GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
            }
        }

        BackgroundMode(const BackgroundMode&) = delete;
        BackgroundMode& operator=(const BackgroundMode&) = delete;

    private:
        bool m_active;
    };

    // Removes duplicates and roots nested inside other roots,
    // so no file is scanned twice and no path set has to be kept in memory.
    QStringList normalizeRoots(const QStringList& input)
    {
        QStringList roots;

        for (const QString& folder : input) {
            QString raw = folder;
            if (raw.startsWith(QLatin1String("file:"), Qt::CaseInsensitive)) {
                const QString local = QUrl(raw).toLocalFile();
                if (!local.isEmpty())
                    raw = local;
            }
            const QString canonical = QFileInfo(raw).canonicalFilePath();

            if (!canonical.isEmpty()
                && !roots.contains(canonical, Qt::CaseInsensitive)) {
                roots.append(canonical);
            }
        }

        QStringList result;

        for (qsizetype i = 0; i < roots.size(); ++i) {
            bool nested = false;

            for (qsizetype j = 0; j < roots.size() && !nested; ++j) {
                if (i == j)
                    continue;

                const QString prefix = roots[j].endsWith('/')
                    ? roots[j]
                    : roots[j] + '/';

                nested = roots[i].startsWith(prefix, Qt::CaseInsensitive);
            }

            if (!nested)
                result.append(roots[i]);
        }

        return result;
    }
}

AntivirusController::AntivirusController(QObject* parent)
    : QObject(parent)
    , m_updateTimer(this)
    , m_scheduledScanTimer(this)
{
    // A database written by an older build lived one level higher; move it
    // before the first read so an upgrade does not look like "not found".
    blade::database::migrateLegacyDatabase();

    // Load persisted settings (including desired realtime / canary / update
    // toggles) before starting any timers.
    loadSettings();

    m_updateTimer.setInterval(kAutoUpdateIntervalMs);
    m_updateTimer.setTimerType(Qt::VeryCoarseTimer);

    connect(&m_updateTimer, &QTimer::timeout, this, [this]() {
        if (m_automaticUpdatesEnabled)
            startUpdate(false);
    });

    if (m_automaticUpdatesEnabled)
        m_updateTimer.start();

    // Report a missing database right away instead of waiting for the first
    // scan attempt to fail. Queued so the QML side is already connected.
    QTimer::singleShot(0, this, [this]() { publishDatabaseStatus(); });

    connect(&m_scheduledScanTimer, &QTimer::timeout, this, [this]() {
        if (!m_scanning.load())
            startFullScan();
    });

    // Real-time protection lifecycle <-> UI switches and notifications.
    connect(&m_realtimeProtection, &RealtimeProtection::activeChanged,
            this, &AntivirusController::realtimeProtectionEnabledChanged);
    connect(&m_realtimeProtection, &RealtimeProtection::statusChanged,
            this, &AntivirusController::statusChanged);

    // Realtime detections arrive on the GUI thread (m_realtimeProtection lives
    // there; m_queue forwards via queued connection). Handle auto-quarantine
    // here and emit controller notifications ONCE with truthful details.
    connect(&m_realtimeProtection, &RealtimeProtection::fileScanned,
            this,
            [this](const QString& path, const QString& verdict,
                   const QString& sha256, const QString& details) {
                if (verdict != QLatin1String("MALICIOUS")
                    && verdict != QLatin1String("SUSPICIOUS"))
                    return;

                if (isExcluded(path) || isWhitelisted(path, sha256))
                    return;

                const QString reported =
                    handleAutoQuarantine(path, verdict, sha256, details);

                emit fileScanned(path, verdict, sha256, reported);
                emit threatDetected(path, verdict, reported);
            });

    // Restore real-time protection across restarts if it was enabled.
    QTimer::singleShot(1500, this, [this]() {
        if (m_realtimeProtectionDesired)
            applyRealtimeProtection();
    });

    // First check shortly after launch (also right after login via autostart).
    QTimer::singleShot(kFirstUpdateDelayMs, this, [this]() {
        if (m_automaticUpdatesEnabled)
            startUpdate(false);
    });

    // Failed update: retry sooner than the regular cycle, with back-off
    // (10, 20, 40, 80 min ...) so a dead source is not hammered.
    connect(this, &AntivirusController::updateFinished, this, [this](bool ok) {
        if (ok) {
            m_updateFailures = 0;

            // Reflect new database state and reload hashes in real-time
            // protection so newly downloaded signatures take effect at once.
            publishDatabaseStatus();
            if (m_realtimeProtectionDesired)
                applyRealtimeProtection();

            return;
        }

        ++m_updateFailures;

        const int shift = std::min(m_updateFailures - 1, 4);
        const int delay = std::min(kRetryBaseDelayMs << shift, kAutoUpdateIntervalMs);

        QTimer::singleShot(delay, this, [this]() {
            if (m_automaticUpdatesEnabled)
                startUpdate(false);
        });
    });
}

bool AntivirusController::databaseAvailable() const
{
    return m_databaseAvailable;
}

void AntivirusController::publishDatabaseStatus()
{
    const bool available = !findDatabase().isEmpty();

    if (available != m_databaseAvailable) {
        m_databaseAvailable = available;
        emit databaseAvailableChanged();
    }

    if (available) {
        emit statusChanged(QStringLiteral("Protection ready"));
        return;
    }

    emit statusChanged(QStringLiteral(
        "Detection database is missing. Run \"Check for updates\" "
        "to download it."));
}

AntivirusController::~AntivirusController()
{
    // Never touch m_canary here: CanaryProtection may already have been
    // destroyed (it is constructed after this controller on the stack).
    m_canary = nullptr;

    m_updateTimer.stop();
    m_scheduledScanTimer.stop();
    m_realtimeProtection.stop();

    // Without this, closing the window during a full scan hangs until it ends.
    m_stopRequested.store(true);

    if (m_worker.joinable())
        m_worker.join();

    // An update in flight is bounded by the WinHTTP timeouts.
    if (m_updateWorker.joinable())
        m_updateWorker.join();
}

bool AntivirusController::scanning() const
{
    return m_scanning.load();
}

// QUICK SCAN: Desktop, Documents, Downloads.
void AntivirusController::startQuickScan()
{
    if (m_scanning.load()) {
        emit statusChanged("A scan is already running.");
        return;
    }

    const QStringList folders = {
        QStandardPaths::writableLocation(QStandardPaths::DesktopLocation),
        QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation),
        QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)
    };

    QStringList existingFolders;

    for (const QString& folder : folders) {
        if (!folder.isEmpty()
            && QFileInfo(folder).isDir()
            && !existingFolders.contains(folder)) {
            existingFolders.append(folder);
        }
    }

    if (existingFolders.isEmpty()) {
        emit statusChanged("Quick scan: no user folders were found.");
        return;
    }

    startScan(existingFolders);
}

// FULL SCAN: all fixed drives.
void AntivirusController::startFullScan()
{
    if (m_scanning.load()) {
        emit statusChanged("A scan is already running.");
        return;
    }

    QStringList folders;

    for (const QFileInfo& drive : QDir::drives()) {
        const QString root = drive.absoluteFilePath();
        const auto* drivePath = reinterpret_cast<LPCWSTR>(root.utf16());

        if (GetDriveTypeW(drivePath) == DRIVE_FIXED
            && QFileInfo(root).isDir()) {
            folders.append(root);
        }
    }

    if (folders.isEmpty()) {
        emit statusChanged("No fixed drives found.");
        return;
    }

    startScan(folders);
}

// CUSTOM SCAN: one selected folder.
void AntivirusController::startCustomScan(const QUrl& folderUrl)
{
    if (m_scanning.load()) {
        emit statusChanged("A scan is already running.");
        return;
    }

    const QString folder = folderUrl.toLocalFile();

    if (folder.isEmpty() || !QFileInfo(folder).isDir()) {
        emit statusChanged("Invalid folder selected.");
        return;
    }

    startScan({ folder });
}

void AntivirusController::stopScan()
{
    if (!m_scanning.load()) {
        emit statusChanged("No active scan to stop.");
        return;
    }

    m_stopRequested.store(true);
    emit statusChanged("Stopping scan...");
}

void AntivirusController::checkUpdates()
{
    startUpdate(true);
}

// manual = button/tray click (reports progress and "already running");
// automatic runs stay quiet while a scan is showing its own status and
// honour the persisted automaticUpdatesEnabled switch.
void AntivirusController::startUpdate(bool manual)
{
    if (!manual && !m_automaticUpdatesEnabled)
        return;

    if (m_updating.exchange(true)) {
        if (manual)
            emit statusChanged("An update is already running.");
        return;
    }

    if (m_updateWorker.joinable())
        m_updateWorker.join();

    const QString dir = dataDir();

    if (manual)
        emit statusChanged("Checking for updates...");

    m_updateWorker = std::thread(
        [this, dir, manual]() {
            BackgroundMode background;

            std::string report;
            bool ok = false;

            try {
                QDir().mkpath(dir);

                const auto toPath = [](const QString& p) {
                    return std::filesystem::path(p.toStdWString());
                };

                // dir/sources.txt (one https URL per line) overrides the
                // built-in signed feed; every source must still pass
                // RSA signature verification before being applied.
                const std::vector<std::string> sources =
                    Updater::loadSources(toPath(dir + "/sources.txt"));

                Updater updater;

                ok = updater.updateHashes(
                    toPath(dir + "/hashes.txt"),
                    toPath(dir + "/update_state.txt"),
                    sources,
                    report,
                    manual,
                    [this, manual](const std::string& message) {
                        if (manual)
                            emit statusChanged(QString::fromStdString(message));
                    });
            }
            catch (const std::exception& e) {
                report = std::string("Update crashed: ") + e.what();
            }
            catch (...) {
                report = "Update crashed: unknown error";
            }

            QString text = QString::fromStdString(report).trimmed();
            text.remove('\r');
            text.replace('\n', " | ");

            m_updating.store(false);

            if (manual || !m_scanning.load()) {
                emit statusChanged(
                    QString(ok ? "Update: %1" : "Update problem: %1").arg(text));
            }

            emit updateFinished(ok);
        }
    );
}

// COMMON SCANNING ENGINE
void AntivirusController::startScan(const QStringList& folders)
{
    if (m_scanning.exchange(true)) {
        emit statusChanged("A scan is already running.");
        return;
    }

    if (m_worker.joinable())
        m_worker.join();

    m_stopRequested.store(false);

    m_lastScanResults.clear();

    const QString databasePath = findDatabase();

    if (databasePath.isEmpty()) {
        m_scanning.store(false);

        emit scanningChanged();
        publishDatabaseStatus();
        return;
    }

    const QStringList roots = normalizeRoots(folders);
    const QString cachePath = dataDir() + "/scan_cache.bin";

    if (roots.isEmpty()) {
        m_scanning.store(false);

        emit scanningChanged();
        emit statusChanged("Nothing to scan.");
        return;
    }

    emit scanningChanged();
    emit statusChanged("Preparing scanner...");

    m_worker = std::thread(
        [this, roots, databasePath, cachePath]() {
            BackgroundMode background;

            int scanned = 0;
            int detected = 0;
            int suspicious = 0;
            int errors = 0;
            int skipped = 0;
            bool initFailed = false;
            QString initDetail;
            QString failure;

            QElapsedTimer totalTimer;
            totalTimer.start();

            // An exception escaping a std::thread calls std::terminate().
            try {
                Scanner scanner;

                if (!scanner.initialize(
                        std::filesystem::path(databasePath.toStdWString()),
                        std::filesystem::path(cachePath.toStdWString()))) {
                    initFailed = true;
                    initDetail = QString::fromStdString(scanner.lastError());
                }
                else {
                    emit statusChanged("Scanning files...");

                    QElapsedTimer progressTimer;
                    progressTimer.start();

                    const auto processFile = [&](const QString& path) {
                        if (m_stopRequested.load())
                            return;

                        if (isExcluded(path)) {
                            ++skipped;
                            return;
                        }

                        ++scanned;

                        const ScanResult result = scanner.scan(
                            std::filesystem::path(path.toStdWString()));
                        const QString verdict =
                            QString::fromStdString(result.verdict);
                        const QString sha256 =
                            QString::fromStdString(result.sha256);

                        // Whitelist overrides any detection.
                        if (isWhitelisted(path, sha256))
                            return;

                        QString details = QString::fromStdString(result.details);

                        if (verdict == QLatin1String("MALICIOUS")
                            || verdict == QLatin1String("SUSPICIOUS")) {
                            details = handleAutoQuarantine(
                                path, verdict, sha256, details);
                            if (details.isEmpty()) {
                                details = verdict == QLatin1String("MALICIOUS")
                                    ? QStringLiteral("Malicious file detected")
                                    : QStringLiteral("Suspicious file detected");
                            }
                        }

                        ScanEntry entry;
                        entry.path = path;
                        entry.verdict = verdict;
                        entry.sha256 = sha256;
                        entry.details = details;
                        m_lastScanResults.push_back(entry);

                        if (verdict == QLatin1String("MALICIOUS")) {
                            ++detected;
                            emit fileScanned(path, verdict, sha256, details);
                            emit threatDetected(path, verdict, details);
                        }
                        else if (verdict == QLatin1String("SUSPICIOUS")) {
                            ++suspicious;
                            emit fileScanned(path, verdict, sha256, details);
                            emit threatDetected(path, verdict, details);
                        }
                        else if (verdict == QLatin1String("ERROR")) {
                            ++errors;
                        }
                        else if (verdict == QLatin1String("SKIPPED")) {
                            ++skipped;
                        }

                        if (progressTimer.hasExpired(250)) {
                            emit scanProgress(
                                QString("Checked %1 files...").arg(scanned));
                            emit scanStats(
                                scanned, detected, suspicious, errors, skipped,
                                totalTimer.elapsed(),
                                QDir::toNativeSeparators(path));
                            progressTimer.restart();
                        }
                    };

                    for (const QString& root : roots) {
                        if (m_stopRequested.load())
                            break;

                        // Support scanning individual files (drag & drop,
                        // process scan) as well as whole folders.
                        if (QFileInfo(root).isFile()) {
                            processFile(root);
                            continue;
                        }

                        QDirIterator it(
                            root,
                            QDir::Files
                            | QDir::Hidden
                            | QDir::System
                            | QDir::NoDotAndDotDot,
                            QDirIterator::Subdirectories
                        );

                        while (it.hasNext()) {
                            if (m_stopRequested.load())
                                break;

                            processFile(it.next());
                        }
                    }

                    // Remember clean files so the next scan is much faster.
                    scanner.saveCache();

                    appendScanHistory(
                        scanned, detected, suspicious, errors, skipped,
                        totalTimer.elapsed());
                }
            }
            catch (const std::exception& e) {
                ++errors;
                failure = QString("Scan aborted: %1").arg(QString::fromUtf8(e.what()));
                qCritical() << "[BladeAntivirus] scan thread exception:" << e.what();
            }
            catch (...) {
                ++errors;
                failure = "Scan aborted: unknown error";
                qCritical() << "[BladeAntivirus] scan thread: unknown exception";
            }

            if (initFailed) {
                failure = initDetail.isEmpty()
                    ? QStringLiteral("Scanner initialization failed. Run \"Check for updates\".")
                    : QStringLiteral("Scanner initialization failed: %1").arg(initDetail);
            }

            const bool stopped = m_stopRequested.load();
            m_scanning.store(false);
            m_stopRequested.store(false);

            emit scanningChanged();

            if (initFailed) {
                emit statusChanged(failure);
                emit scanFinished(0, 0, 1);
                emit scanSummary(0, 0, 0, 1, 0, totalTimer.elapsed(), false, failure);
                return;
            }

            // Tray notification and status line count both kinds as "threats".
            emit scanFinished(scanned, detected + suspicious, errors);
            emit scanSummary(
                scanned, detected, suspicious, errors, skipped,
                totalTimer.elapsed(), stopped, failure);

            emit statusChanged(
                QString("Scan %1. Checked: %2, malicious: %3, suspicious: %4, unreadable: %5, skipped: %6")
                .arg(stopped ? "stopped" : "finished")
                .arg(scanned)
                .arg(detected)
                .arg(suspicious)
                .arg(errors)
                .arg(skipped)
            );
        }
    );
}

QStringList AntivirusController::exclusions() const
{
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
    return m_exclusions;
}

void AntivirusController::addExclusion(const QString& path)
{
    const QString canonical = normalizeLocalPath(path);
    if (canonical.isEmpty() || canonical == QLatin1String("."))
        return;

    bool changed = false;
    bool restartRealtime = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        if (!m_exclusions.contains(canonical, Qt::CaseInsensitive)) {
            m_exclusions.append(canonical);
            changed = true;
            restartRealtime = m_realtimeProtectionDesired && m_realtimeProtection.active();
        }
    }

    if (!changed)
        return;

    saveSettings();
    emit exclusionsChanged();

    if (restartRealtime)
        applyRealtimeProtection();
}

void AntivirusController::removeExclusion(const QString& path)
{
    bool changed = false;
    bool restartRealtime = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        changed = removeMatching(m_exclusions, path) > 0;
        restartRealtime = changed && m_realtimeProtectionDesired && m_realtimeProtection.active();
    }

    if (!changed)
        return;

    saveSettings();
    emit exclusionsChanged();

    if (restartRealtime)
        applyRealtimeProtection();
}

void AntivirusController::clearExclusions()
{
    bool changed = false;
    bool restartRealtime = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        changed = !m_exclusions.isEmpty();
        m_exclusions.clear();
        restartRealtime = changed && m_realtimeProtectionDesired && m_realtimeProtection.active();
    }

    if (!changed)
        return;

    saveSettings();
    emit exclusionsChanged();

    if (restartRealtime)
        applyRealtimeProtection();
}

bool AntivirusController::isExcluded(const QString& path) const
{
    const QString candidate = cleanComparablePath(path);
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
    for (const QString& exclusion : m_exclusions) {
        if (matchesPathRule(candidate, cleanComparablePath(exclusion)))
            return true;
    }
    return false;
}

void AntivirusController::startPathsScan(const QStringList& paths) { startScan(paths); }

void AntivirusController::scanRunningProcesses() {
    QStringList processPaths;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == 0) continue;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (!process) continue;
            wchar_t buffer[MAX_PATH]; DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameW(process, 0, buffer, &size)) {
                const QString path = QString::fromWCharArray(buffer, static_cast<int>(size));
                if (!path.isEmpty() && !processPaths.contains(path, Qt::CaseInsensitive))
                    processPaths.append(path);
            }
            CloseHandle(process);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    if (!processPaths.isEmpty()) startScan(processPaths);
}

QString AntivirusController::quarantineRoot() const { return dataDir() + "/quarantine"; }

bool AntivirusController::quarantineFile(const QString& path)
{
    QMutexLocker<QRecursiveMutex> locker(&m_quarantineMutex);

    const QString cleanPath = normalizeLocalPath(path);
    if (cleanPath.isEmpty())
        return false;

    const QFileInfo info(cleanPath);
    if (!info.exists() || !info.isFile() || info.isSymLink())
        return false;

    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces).toLower();
    const QString dir = quarantineRoot() + "/" + id;
    if (!QDir().mkpath(dir))
        return false;

    const QString payloadPath = dir + "/payload.bin";
    QByteArray sha256Hex;
    qint64 plainSize = 0;

    if (!encryptFileTo(cleanPath, payloadPath, sha256Hex, plainSize)) {
        QDir(dir).removeRecursively();
        return false;
    }

    QJsonObject manifest;
    manifest["id"] = id;
    manifest["originalPath"] = cleanPath;
    manifest["fileName"] = info.fileName();
    manifest["sha256"] = QString::fromLatin1(sha256Hex);
    manifest["quarantinedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    manifest["size"] = plainSize;
    manifest["encrypted"] = true;

    QSaveFile mf(dir + "/manifest.json");
    const QByteArray json = QJsonDocument(manifest).toJson(QJsonDocument::Indented);
    if (!mf.open(QIODevice::WriteOnly)
        || mf.write(json) != json.size()
        || !mf.commit()) {
        QDir(dir).removeRecursively();
        return false;
    }

    // Only remove the original once the encrypted copy and manifest are safely
    // committed to disk. If deletion fails, roll back the quarantine entry so
    // the caller is never told a still-present file was quarantined.
    if (!forceRemoveFile(cleanPath)) {
        QDir(dir).removeRecursively();
        return false;
    }

    locker.unlock();
    emit quarantineChanged();
    return true;
}

bool AntivirusController::restoreQuarantined(const QString& id)
{
    if (!isValidQuarantineId(id))
        return false;

    QMutexLocker<QRecursiveMutex> locker(&m_quarantineMutex);

    const QString dir = quarantineRoot() + "/" + id;
    QFile mf(dir + "/manifest.json");
    if (!mf.open(QIODevice::ReadOnly))
        return false;
    const QJsonDocument doc = QJsonDocument::fromJson(mf.readAll());
    mf.close();

    if (!doc.isObject())
        return false;

    const QJsonObject obj = doc.object();
    const QString originalPath = obj.value("originalPath").toString();
    const QString fileName = obj.value("fileName").toString();

    if (originalPath.isEmpty() || !QDir::isAbsolutePath(originalPath) || fileName.isEmpty()) {
        emit statusChanged(QStringLiteral("Restore failed: invalid quarantine metadata."));
        return false;
    }

    if (QFileInfo::exists(originalPath)) {
        emit statusChanged(
            QStringLiteral("Restore failed: a file already exists at %1").arg(originalPath));
        return false;
    }

    QString payloadPath = dir + "/payload.bin";
    if (!QFileInfo::exists(payloadPath)
        && !fileName.contains(QLatin1Char('/'))
        && !fileName.contains(QLatin1Char('\\'))) {
        payloadPath = dir + "/" + fileName;
    }

    QByteArray plain;
    if (!decryptFileToBytes(payloadPath, plain)) {
        emit statusChanged(QStringLiteral("Restore failed: could not decrypt quarantine data."));
        return false;
    }

    const QString expectedSha = obj.value("sha256").toString().toLower();
    if (!expectedSha.isEmpty()) {
        const QByteArray actualSha =
            QCryptographicHash::hash(plain, QCryptographicHash::Sha256).toHex();
        if (QString::fromLatin1(actualSha) != expectedSha) {
            emit statusChanged(QStringLiteral("Restore failed: integrity check failed (SHA-256 mismatch)."));
            return false;
        }
    }

    if (!QDir().mkpath(QFileInfo(originalPath).absolutePath())) {
        emit statusChanged(QStringLiteral("Restore failed: cannot create target folder."));
        return false;
    }

    QSaveFile out(originalPath);
    if (!out.open(QIODevice::WriteOnly)
        || out.write(plain) != plain.size()
        || !out.commit()) {
        emit statusChanged(QStringLiteral("Restore failed: could not write the restored file."));
        return false;
    }

    QDir(dir).removeRecursively();
    locker.unlock();

    emit quarantineChanged();
    emit statusChanged(QStringLiteral("Restored %1").arg(originalPath));
    return true;
}

bool AntivirusController::deleteQuarantined(const QString& id)
{
    if (!isValidQuarantineId(id))
        return false;

    bool removed = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_quarantineMutex);
        const QString dir = quarantineRoot() + "/" + id;
        if (QDir(dir).exists())
            removed = QDir(dir).removeRecursively();
    }

    if (removed)
        emit quarantineChanged();

    return removed;
}

QStringList AntivirusController::quarantinedFiles() const
{
    struct Item { QString id; QString fileName; QString originalPath; QString date; };
    std::vector<Item> items;

    {
        QMutexLocker<QRecursiveMutex> locker(&m_quarantineMutex);
        QDir root(quarantineRoot());
        if (!root.exists())
            return {};

        for (const QString& id : root.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            if (!isValidQuarantineId(id))
                continue;

            QFile mf(root.filePath(id) + "/manifest.json");
            if (!mf.open(QIODevice::ReadOnly))
                continue;

            const QJsonDocument doc = QJsonDocument::fromJson(mf.readAll());
            mf.close();
            const QJsonObject o = doc.object();
            items.push_back(Item{
                id,
                o.value("fileName").toString(),
                o.value("originalPath").toString(),
                o.value("quarantinedAt").toString()
            });
        }
    }

    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) {
        return a.date > b.date; // newest first
    });

    QStringList result;
    result.reserve(static_cast<qsizetype>(items.size()));
    for (const Item& item : items)
        result.append(QString("%1|%2|%3").arg(item.id, item.fileName, item.originalPath));
    return result;
}

bool AntivirusController::whitelistAndRestoreQuarantined(const QString& id)
{
    if (!isValidQuarantineId(id))
        return false;

    QString sha256;
    QString originalPath;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_quarantineMutex);
        QFile mf(quarantineRoot() + "/" + id + "/manifest.json");
        if (!mf.open(QIODevice::ReadOnly))
            return false;
        const QJsonObject o = QJsonDocument::fromJson(mf.readAll()).object();
        sha256 = o.value("sha256").toString().toLower();
        originalPath = o.value("originalPath").toString();
    }

    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        if (isValidSha256Hex(sha256)
            && !m_whitelistHashes.contains(sha256, Qt::CaseInsensitive))
            m_whitelistHashes.append(sha256);

        const QString cleanOriginal = normalizeLocalPath(originalPath);
        if (!cleanOriginal.isEmpty()
            && !m_whitelistPaths.contains(cleanOriginal, Qt::CaseInsensitive))
            m_whitelistPaths.append(cleanOriginal);
    }

    saveSettings();
    emit whitelistHashesChanged();
    emit whitelistPathsChanged();

    return restoreQuarantined(id);
}

void AntivirusController::setScheduledScanEnabled(bool enabled)
{
    if (m_scheduledScanEnabled != enabled) {
        m_scheduledScanEnabled = enabled;
        emit scheduledScanEnabledChanged();
    }
    if (enabled) {
        m_scheduledScanTimer.setInterval(m_scheduledScanIntervalMinutes * 60 * 1000);
        if (!m_scheduledScanTimer.isActive())
            m_scheduledScanTimer.start();
    } else {
        m_scheduledScanTimer.stop();
    }
    saveSettings();
}

void AntivirusController::setScheduledScanIntervalMinutes(int minutes)
{
    if (minutes < 5) minutes = 5;
    if (m_scheduledScanIntervalMinutes != minutes) {
        m_scheduledScanIntervalMinutes = minutes;
        emit scheduledScanIntervalMinutesChanged();
    }
    m_scheduledScanTimer.setInterval(minutes * 60 * 1000);
    saveSettings();
}

bool AntivirusController::scheduledScanEnabled() const { return m_scheduledScanEnabled; }
int AntivirusController::scheduledScanIntervalMinutes() const { return m_scheduledScanIntervalMinutes; }

bool AntivirusController::exportLastScanReport(const QString& filePath) const {
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) return false;
    QTextStream stream(&file);
    stream << "path,verdict,sha256,details\n";
    for (const ScanEntry& entry : m_lastScanResults) {
        stream << "\"" << entry.path << "\"," << entry.verdict << "," << entry.sha256 << ",\"" << entry.details << "\"\n";
    }
    file.close();
    return true;
}

QStringList AntivirusController::recentScanHistory() const {
    QFile file(dataDir() + "/scan_history.json");
    if (!file.open(QIODevice::ReadOnly)) return {};
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll());
    file.close();
    QStringList result;
    for (const QJsonValue& v : doc.array()) {
        const QJsonObject o = v.toObject();
        result.append(QString("%1 | %2 files | %3 malicious | %4 suspicious")
            .arg(o.value("finishedAt").toString())
            .arg(o.value("scanned").toInt())
            .arg(o.value("detected").toInt())
            .arg(o.value("suspicious").toInt()));
    }
    return result;
}

void AntivirusController::appendScanHistory(int scanned, int detected, int suspicious, int errors, int skipped, qint64 elapsedMs) {
    QDir().mkpath(dataDir());
    QFile file(dataDir() + "/scan_history.json");
    QJsonArray array;
    if (file.open(QIODevice::ReadOnly)) { array = QJsonDocument::fromJson(file.readAll()).array(); file.close(); }
    QJsonObject entry;
    entry["finishedAt"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    entry["scanned"] = scanned; entry["detected"] = detected;
    entry["suspicious"] = suspicious; entry["errors"] = errors;
    entry["skipped"] = skipped; entry["elapsedMs"] = elapsedMs;
    array.append(entry);
    while (array.size() > 50) array.removeFirst();
    QSaveFile out(dataDir() + "/scan_history.json");
    if (out.open(QIODevice::WriteOnly)) {
        out.write(QJsonDocument(array).toJson(QJsonDocument::Indented));
        out.commit();
    }
}

void AntivirusController::loadSettings()
{
    QSettings settings("BladeAntivirus", "BladeAntivirus");
    m_exclusions = settings.value("exclusions").toStringList();

    m_whitelistPaths = settings.value("whitelistPaths").toStringList();
    m_whitelistHashes = settings.value("whitelistHashes").toStringList();

    m_scheduledScanEnabled = settings.value("scheduledScanEnabled", false).toBool();
    m_scheduledScanIntervalMinutes =
        std::max(5, settings.value("scheduledScanIntervalMinutes", 60).toInt());

    m_realtimeProtectionDesired =
        settings.value("realtimeProtectionEnabled", true).toBool();
    m_canaryDesired =
        settings.value("canaryProtectionEnabled", false).toBool();
    m_autoQuarantineEnabled.store(
        settings.value("autoQuarantineEnabled", true).toBool());
    m_autoQuarantineSuspicious.store(
        settings.value("autoQuarantineSuspicious", false).toBool());
    m_automaticUpdatesEnabled =
        settings.value("automaticUpdatesEnabled", true).toBool();

    m_scheduledScanTimer.setInterval(m_scheduledScanIntervalMinutes * 60 * 1000);
    m_scheduledScanTimer.setTimerType(Qt::VeryCoarseTimer);
    if (m_scheduledScanEnabled)
        m_scheduledScanTimer.start();
}

void AntivirusController::saveSettings()
{
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
    QSettings settings("BladeAntivirus", "BladeAntivirus");
    settings.setValue("exclusions", m_exclusions);
    settings.setValue("whitelistPaths", m_whitelistPaths);
    settings.setValue("whitelistHashes", m_whitelistHashes);
    settings.setValue("scheduledScanEnabled", m_scheduledScanEnabled);
    settings.setValue("scheduledScanIntervalMinutes", m_scheduledScanIntervalMinutes);
    settings.setValue("realtimeProtectionEnabled", m_realtimeProtectionDesired);
    settings.setValue("canaryProtectionEnabled", m_canaryDesired);
    settings.setValue("autoQuarantineEnabled", m_autoQuarantineEnabled.load());
    settings.setValue("autoQuarantineSuspicious", m_autoQuarantineSuspicious.load());
    settings.setValue("automaticUpdatesEnabled", m_automaticUpdatesEnabled);
}

bool AntivirusController::realtimeProtectionEnabled() const
{
    // Reflect actual runtime state (a failed start must not look "on").
    return m_realtimeProtection.active();
}

bool AntivirusController::canaryProtectionEnabled() const
{
    return m_canary ? m_canary->active() : false;
}

bool AntivirusController::autoQuarantineEnabled() const
{
    return m_autoQuarantineEnabled.load();
}

bool AntivirusController::autoQuarantineSuspicious() const
{
    return m_autoQuarantineSuspicious.load();
}

bool AntivirusController::automaticUpdatesEnabled() const
{
    return m_automaticUpdatesEnabled;
}

bool AntivirusController::startWithWindows() const
{
    const QSettings registry(autostartRegistryPath(), QSettings::NativeFormat);
    return registry.contains(autostartValueName());
}

void AntivirusController::attachCanaryProtection(CanaryProtection* canary)
{
    if (m_canary == canary)
        return;

    m_canary = canary;

    if (m_canary) {
        connect(m_canary, &CanaryProtection::activeChanged,
                this, &AntivirusController::canaryProtectionEnabledChanged);
        if (m_canaryDesired && !m_canary->active())
            m_canary->start();
    }

    emit canaryProtectionEnabledChanged();
}

void AntivirusController::applyRealtimeProtection()
{
    if (!m_realtimeProtectionDesired) {
        m_realtimeProtection.stop();
        return;
    }

    const QString db = findDatabase();
    if (db.isEmpty()) {
        m_realtimeProtection.stop();
        emit statusChanged(
            QStringLiteral("Real-Time Protection: hash database is missing. Run \"Check for updates\"."));
        return;
    }

    QStringList dirs;
    const QString home = QStandardPaths::writableLocation(QStandardPaths::HomeLocation);
    if (!home.isEmpty())
        dirs << home;

    QStringList extra;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        extra = m_exclusions;
    }
    // Never watch our own database, quarantine or install folders.
    extra << dataDir() << quarantineRoot();

    m_realtimeProtection.start(
        dirs, db, dataDir() + "/scan_cache.bin", extra);
}

void AntivirusController::setRealtimeProtectionEnabled(bool enabled)
{
    if (m_realtimeProtectionDesired != enabled) {
        m_realtimeProtectionDesired = enabled;
        saveSettings();
    }

    applyRealtimeProtection();
    emit realtimeProtectionEnabledChanged();
}

void AntivirusController::setCanaryProtectionEnabled(bool enabled)
{
    if (m_canaryDesired != enabled) {
        m_canaryDesired = enabled;
        saveSettings();
    }

    if (m_canary) {
        if (enabled)
            m_canary->start();
        else
            m_canary->stop();
    }

    emit canaryProtectionEnabledChanged();
}

void AntivirusController::setAutoQuarantineEnabled(bool enabled)
{
    if (m_autoQuarantineEnabled.load() != enabled) {
        m_autoQuarantineEnabled.store(enabled);
        saveSettings();
        emit autoQuarantineEnabledChanged();
    }
}

void AntivirusController::setAutoQuarantineSuspicious(bool enabled)
{
    if (m_autoQuarantineSuspicious.load() != enabled) {
        m_autoQuarantineSuspicious.store(enabled);
        saveSettings();
        emit autoQuarantineSuspiciousChanged();
    }
}

void AntivirusController::setAutomaticUpdatesEnabled(bool enabled)
{
    if (m_automaticUpdatesEnabled == enabled)
        return;

    m_automaticUpdatesEnabled = enabled;
    saveSettings();

    if (enabled)
        m_updateTimer.start();
    else
        m_updateTimer.stop();

    emit automaticUpdatesEnabledChanged();
}

void AntivirusController::setStartWithWindows(bool enabled)
{
    QSettings registry(autostartRegistryPath(), QSettings::NativeFormat);

    if (enabled) {
        registry.setValue(
            autostartValueName(),
            QStringLiteral("\"%1\" --background").arg(
                QDir::toNativeSeparators(
                    QCoreApplication::applicationFilePath())));
    } else {
        registry.remove(autostartValueName());
    }

    registry.sync();
    emit startWithWindowsChanged();
}

QString AntivirusController::handleAutoQuarantine(
    const QString& path,
    const QString& verdict,
    const QString& sha256,
    const QString& details)
{
    const bool isMalicious = (verdict == QLatin1String("MALICIOUS"));
    const bool isSuspicious = (verdict == QLatin1String("SUSPICIOUS"));

    if (!isMalicious && !isSuspicious)
        return details;

    if (isMalicious && !m_autoQuarantineEnabled.load())
        return details;

    if (isSuspicious && !m_autoQuarantineSuspicious.load())
        return details;

    const QString cleanPath = cleanComparablePath(path);
    if (cleanPath.isEmpty() || !QFileInfo::exists(cleanPath))
        return details;

    if (isExcluded(cleanPath) || isWhitelisted(cleanPath, sha256))
        return details;

    // Never auto-quarantine our own executable, bundled data, database or
    // quarantine store.
    const QString appDir = cleanComparablePath(QCoreApplication::applicationDirPath());
    const QString ownData = cleanComparablePath(dataDir());
    const QString qRoot = cleanComparablePath(quarantineRoot());

    if (matchesPathRule(cleanPath, appDir)
        || matchesPathRule(cleanPath, ownData)
        || matchesPathRule(cleanPath, qRoot))
        return details;

    const QString baseDetails = details.trimmed().isEmpty()
        ? (isMalicious
            ? QStringLiteral("Malicious file detected")
            : QStringLiteral("Suspicious file detected"))
        : details;

    if (quarantineFile(cleanPath)) {
        emit statusChanged(
            QStringLiteral("Auto-quarantined: %1").arg(QFileInfo(cleanPath).fileName()));
        return baseDetails + QStringLiteral(" | Quarantined automatically");
    }

    emit statusChanged(
        QStringLiteral("Auto-quarantine failed (file left in place): %1").arg(cleanPath));
    return baseDetails + QStringLiteral(" | Auto-quarantine failed (file left in place)");
}

QStringList AntivirusController::whitelistPaths() const
{
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
    return m_whitelistPaths;
}

QStringList AntivirusController::whitelistHashes() const
{
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
    return m_whitelistHashes;
}

void AntivirusController::addToWhitelist(const QString& path)
{
    const QString canonical = normalizeLocalPath(path);
    if (canonical.isEmpty() || canonical == QLatin1String("."))
        return;

    bool changed = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        if (!m_whitelistPaths.contains(canonical, Qt::CaseInsensitive)) {
            m_whitelistPaths.append(canonical);
            changed = true;
        }
    }

    if (!changed)
        return;

    saveSettings();
    emit whitelistPathsChanged();
}

void AntivirusController::removeFromWhitelist(const QString& path)
{
    bool changed = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        changed = removeMatching(m_whitelistPaths, path) > 0;
    }

    if (!changed)
        return;

    saveSettings();
    emit whitelistPathsChanged();
}

void AntivirusController::clearWhitelist()
{
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        m_whitelistPaths.clear();
        m_whitelistHashes.clear();
    }
    saveSettings();
    emit whitelistPathsChanged();
    emit whitelistHashesChanged();
}

void AntivirusController::addHashToWhitelist(const QString& hash)
{
    const QString clean = hash.trimmed().toLower();
    if (!isValidSha256Hex(clean))
        return;

    bool changed = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        if (!m_whitelistHashes.contains(clean, Qt::CaseInsensitive)) {
            m_whitelistHashes.append(clean);
            changed = true;
        }
    }

    if (!changed)
        return;

    saveSettings();
    emit whitelistHashesChanged();
}

void AntivirusController::removeHashFromWhitelist(const QString& hash)
{
    const QString clean = hash.trimmed().toLower();
    bool changed = false;
    {
        QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);
        changed = removeMatching(m_whitelistHashes, clean) > 0;
    }

    if (!changed)
        return;

    saveSettings();
    emit whitelistHashesChanged();
}

bool AntivirusController::isWhitelisted(const QString& path, const QString& sha256) const
{
    const QString candidate = cleanComparablePath(path);
    QMutexLocker<QRecursiveMutex> locker(&m_listsMutex);

    for (const QString& w : m_whitelistPaths) {
        if (matchesPathRule(candidate, cleanComparablePath(w)))
            return true;
    }

    if (!sha256.isEmpty()) {
        for (const QString& h : m_whitelistHashes) {
            if (sha256.compare(h, Qt::CaseInsensitive) == 0)
                return true;
        }
    }

    return false;
}
