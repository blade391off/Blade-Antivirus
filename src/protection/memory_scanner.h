#pragma once

#include <QObject>
#include <QString>
#include <QStringList>

#include <atomic>
#include <thread>

// Scans the memory of running processes for known malware indicators
// (suspicious strings, shellcode patterns). Reports processes that contain
// indicators so the user can investigate or terminate them.
class MemoryScanner final : public QObject
{
    Q_OBJECT

        Q_PROPERTY(bool active READ active NOTIFY activeChanged)

public:
    explicit MemoryScanner(QObject* parent = nullptr);
    ~MemoryScanner() override;

    MemoryScanner(const MemoryScanner&) = delete;
    MemoryScanner& operator=(const MemoryScanner&) = delete;

    bool active() const;

    Q_INVOKABLE bool start();
    Q_INVOKABLE void stop();
    Q_INVOKABLE void scanOnce();

signals:
    void activeChanged();
    void statusChanged(const QString& status);
    void threatFound(quint32 pid, const QString& processName, const QString& indicator);

private:
    void worker();
    void scanProcesses();

    std::atomic_bool m_active{ false };
    std::thread m_worker;
};