#include "canary_protection.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRandomGenerator>
#include <QStandardPaths>

#include <algorithm>
#include <chrono>
#include <thread>
#include <vector>

namespace
{
    // A canary file name that looks like a normal document but is hidden.
    QString canaryName()
    {
        static const char* names[] = {
            ".~lock.document.odt#",
            "~$Important.docx",
            ".document_canary",
            "desktop.ini.bak"
        };

        return QString::fromLatin1(names[QRandomGenerator::global()->bounded(4)]);
    }

    void writeCanary(const QString& path)
    {
        QFile file(path);

        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
            return;

        // Random-ish content so the file is not empty and has a stable hash.
        QByteArray data(512, 0);

        for (int i = 0; i < data.size(); ++i)
            data[i] = static_cast<char>(QRandomGenerator::global()->bounded(256));

        file.write(data);
        file.close();

        // Hide the file.
        const std::wstring wpath = path.toStdWString();
        SetFileAttributesW(wpath.c_str(), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    }
}

CanaryProtection::CanaryProtection(QObject* parent)
    : QObject(parent)
{
}

CanaryProtection::~CanaryProtection()
{
    stop();
}

bool CanaryProtection::active() const
{
    return m_active.load();
}

bool CanaryProtection::start(const QStringList& directories)
{
    if (m_active.load())
        return true;

    if (m_worker.joinable())
        m_worker.join();

    if (directories.isEmpty()) {
        m_directories.clear();
        m_directories << QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
        m_directories << QStandardPaths::writableLocation(QStandardPaths::DesktopLocation);
        m_directories << QStandardPaths::writableLocation(QStandardPaths::PicturesLocation);
    } else {
        m_directories = directories;
    }

    m_directories.erase(
        std::remove_if(m_directories.begin(), m_directories.end(),
            [](const QString& d) { return d.isEmpty() || !QDir(d).exists(); }),
        m_directories.end());

    if (m_directories.isEmpty())
        return false;

    dropCanaries(m_directories);

    m_active.store(true);

    try {
        m_worker = std::thread([this]() { worker(); });
    } catch (...) {
        m_active.store(false);
        emit statusChanged(QStringLiteral("Canary Protection: thread creation failed"));
        return false;
    }

    emit activeChanged();
    emit statusChanged(QStringLiteral("Canary Protection: active"));
    return true;
}

void CanaryProtection::stop()
{
    const bool wasActive = m_active.exchange(false);

    if (m_worker.joinable())
        m_worker.join();

    if (wasActive) {
        emit activeChanged();
        emit statusChanged(QStringLiteral("Canary Protection: stopped"));
    }
}

void CanaryProtection::refresh()
{
    dropCanaries(m_directories);
}

void CanaryProtection::dropCanaries(const QStringList& directories)
{
    for (const QString& dir : directories) {
        const QString path = dir + "/" + canaryName();

        if (!QFile::exists(path))
            writeCanary(path);

        if (!m_canaryPaths.contains(path))
            m_canaryPaths.append(path);
    }
}

void CanaryProtection::worker()
{
    std::vector<HANDLE> handles;
    std::vector<QString> dirs;

    for (const QString& dir : m_directories) {
        HANDLE h = CreateFileW(
            reinterpret_cast<LPCWSTR>(dir.toStdWString().c_str()),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            nullptr);

        if (h != INVALID_HANDLE_VALUE) {
            handles.push_back(h);
            dirs.push_back(dir);
        }
    }

    emit statusChanged(QStringLiteral("Canary Protection: monitoring"));

    std::vector<BYTE> buffer(64 * 1024);

    while (m_active.load()) {
        for (size_t i = 0; i < handles.size(); ++i) {
            DWORD bytesReturned = 0;

            OVERLAPPED overlapped{};
            overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

            const BOOL ok = ReadDirectoryChangesW(
                handles[i],
                buffer.data(),
                static_cast<DWORD>(buffer.size()),
                FALSE,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_ATTRIBUTES,
                &bytesReturned,
                &overlapped,
                nullptr);

            if (!ok) {
                CloseHandle(overlapped.hEvent);
                continue;
            }

            const DWORD wait = WaitForSingleObject(overlapped.hEvent, 500);

            if (wait == WAIT_OBJECT_0) {
                GetOverlappedResult(handles[i], &overlapped, &bytesReturned, FALSE);

                if (bytesReturned > 0) {
                    FILE_NOTIFY_INFORMATION* info =
                        reinterpret_cast<FILE_NOTIFY_INFORMATION*>(buffer.data());

                    for (;;) {
                        QString fileName = QString::fromWCharArray(
                            info->FileName,
                            info->FileNameLength / sizeof(WCHAR));

                        // Check if a canary was touched.
                        for (const QString& canary : m_canaryPaths) {
                            if (canary.endsWith(fileName)) {
                                emit canaryTriggered(
                                    canary,
                                    QStringLiteral("Canary file was modified, renamed or deleted")
                                );
                            }
                        }

                        if (info->NextEntryOffset == 0)
                            break;

                        info = reinterpret_cast<FILE_NOTIFY_INFORMATION*>(
                            reinterpret_cast<BYTE*>(info) + info->NextEntryOffset);
                    }
                }
            }

            CloseHandle(overlapped.hEvent);
        }

        if (!m_active.load())
            break;

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }

    for (HANDLE h : handles)
        CloseHandle(h);
}