#pragma once

#include <QObject>
#include <QString>

#include <atomic>
#include <thread>

// Self-protection: prevents other processes from terminating, injecting into,
// or deleting the BladeAntivirus process. Uses DACL on the process handle and
// a watchdog thread that re-applies protection if it is stripped.
class SelfProtection final : public QObject
{
    Q_OBJECT

        Q_PROPERTY(bool active READ active NOTIFY activeChanged)

public:
    explicit SelfProtection(QObject* parent = nullptr);
    ~SelfProtection() override;

    SelfProtection(const SelfProtection&) = delete;
    SelfProtection& operator=(const SelfProtection&) = delete;

    bool active() const;

    Q_INVOKABLE bool start();
    Q_INVOKABLE void stop();

signals:
    void activeChanged();
    void statusChanged(const QString& status);

private:
    void worker();
    void hardenProcess();
    void hardenFile();

    std::atomic_bool m_active{ false };
    std::thread m_worker;
};