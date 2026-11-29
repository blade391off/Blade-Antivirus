#include "memory_scanner.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tlhelp32.h>

#include <QByteArray>
#include <QString>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace
{
    // Suspicious strings to search for in process memory.
    const char* const g_indicators[] = {
        "Mimikatz",
        "sekurlsa",
        "lsadump",
        "kerberos::",
        "gentilkiwi",
        "Invoke-Mimikatz",
        "IEX (New-Object",
        "DownloadString",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtUnmapViewOfSection",
        "reflective",
        "beacon.dll",
        "cobalt",
        "meterpreter",
        "reverse_tcp",
        "shellcode"
    };

    constexpr size_t g_indicatorCount = sizeof(g_indicators) / sizeof(g_indicators[0]);

    bool getProcessPath(DWORD pid, std::wstring& path)
    {
        HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

        if (!process)
            return false;

        std::vector<wchar_t> buffer(32768);
        DWORD size = static_cast<DWORD>(buffer.size());

        const BOOL success = QueryFullProcessImageNameW(process, 0, buffer.data(), &size);
        CloseHandle(process);

        if (!success || size == 0)
            return false;

        path.assign(buffer.data(), size);
        return true;
    }

    void scanProcessMemory(DWORD pid, const QString& processName,
        std::vector<std::string>& found)
    {
        HANDLE process = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            FALSE, pid);

        if (!process)
            return;

        SYSTEM_INFO si{};
        GetSystemInfo(&si);

        MEMORY_BASIC_INFORMATION mbi{};
        LPVOID address = si.lpMinimumApplicationAddress;

        while (address < si.lpMaximumApplicationAddress) {
            if (VirtualQueryEx(process, address, &mbi, sizeof(mbi)) != sizeof(mbi))
                break;

            if (mbi.State == MEM_COMMIT &&
                (mbi.Protect == PAGE_READWRITE ||
                 mbi.Protect == PAGE_READONLY ||
                 mbi.Protect == PAGE_EXECUTE_READ ||
                 mbi.Protect == PAGE_EXECUTE_READWRITE)) {

                // Skip very large regions to avoid OOM.
                if (mbi.RegionSize <= (4 * 1024 * 1024)) {
                    std::vector<char> buffer(mbi.RegionSize);

                    SIZE_T bytesRead = 0;

                    if (ReadProcessMemory(process, mbi.BaseAddress, buffer.data(),
                        mbi.RegionSize, &bytesRead) && bytesRead > 0) {

                        // Search for each indicator.
                        for (size_t i = 0; i < g_indicatorCount; ++i) {
                            const char* needle = g_indicators[i];
                            const size_t needleLen = strlen(needle);

                            for (SIZE_T j = 0; j + needleLen <= bytesRead; ++j) {
                                if (memcmp(buffer.data() + j, needle, needleLen) == 0) {
                                    // Avoid duplicates.
                                    bool already = false;

                                    for (const auto& f : found) {
                                        if (f == needle) { already = true; break; }
                                    }

                                    if (!already)
                                        found.push_back(needle);

                                    break;
                                }
                            }
                        }
                    }
                }
            }

            address = reinterpret_cast<LPVOID>(
                reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize);
        }

        CloseHandle(process);
    }
}

MemoryScanner::MemoryScanner(QObject* parent)
    : QObject(parent)
{
}

MemoryScanner::~MemoryScanner()
{
    stop();
}

bool MemoryScanner::active() const
{
    return m_active.load();
}

bool MemoryScanner::start()
{
    if (m_active.load())
        return true;

    m_active.store(true);

    try {
        m_worker = std::thread([this]() { worker(); });
    } catch (...) {
        m_active.store(false);
        emit statusChanged(QStringLiteral("Memory Scanner: thread creation failed"));
        return false;
    }

    emit activeChanged();
    emit statusChanged(QStringLiteral("Memory Scanner: active"));
    return true;
}

void MemoryScanner::stop()
{
    const bool wasActive = m_active.exchange(false);

    if (m_worker.joinable())
        m_worker.join();

    if (wasActive) {
        emit activeChanged();
        emit statusChanged(QStringLiteral("Memory Scanner: stopped"));
    }
}

void MemoryScanner::scanOnce()
{
    scanProcesses();
}

void MemoryScanner::worker()
{
    emit statusChanged(QStringLiteral("Memory Scanner: monitoring"));

    while (m_active.load()) {
        scanProcesses();
        std::this_thread::sleep_for(std::chrono::seconds(30));
    }
}

void MemoryScanner::scanProcesses()
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);

    if (snapshot == INVALID_HANDLE_VALUE)
        return;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (!Process32FirstW(snapshot, &entry)) {
        CloseHandle(snapshot);
        return;
    }

    do {
        if (entry.th32ProcessID <= 4)
            continue;

        std::wstring path;

        if (!getProcessPath(entry.th32ProcessID, path))
            continue;

        // Skip system processes and our own.
        QString lower = QString::fromStdWString(path).toLower();

        if (lower.contains("system32") || lower.contains("bladeantivirus"))
            continue;

        std::vector<std::string> found;
        scanProcessMemory(entry.th32ProcessID, QString::fromStdWString(path), found);

        if (!found.empty()) {
            QString indicators;

            for (const auto& f : found) {
                if (!indicators.isEmpty())
                    indicators += ", ";
                indicators += QString::fromStdString(f);
            }

            emit threatFound(
                static_cast<quint32>(entry.th32ProcessID),
                QString::fromStdWString(path),
                indicators
            );
        }
    } while (Process32NextW(snapshot, &entry));

    CloseHandle(snapshot);
}