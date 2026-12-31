#pragma once

#include <QObject>
#include <QString>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

// Self-protection: prevents other processes from terminating, injecting into,
// or modifying the running BladeAntivirus executable. Uses DACLs on the
// process and executable file while active and restores the original DACLs
// on stop() / shutdown.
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
    void saveOriginalDacls();
    void restoreOriginalDacls();

    std::atomic_bool m_active{ false };
    std::thread m_worker;
    std::mutex m_mutex;
    std::condition_variable m_cv;

    std::vector<std::uint8_t> m_savedFileSd;
    bool m_savedFileDaclProtected = false;
    bool m_hasSavedFileSd = false;

    std::vector<std::uint8_t> m_savedProcessSd;
    bool m_savedProcessDaclProtected = false;
    bool m_hasSavedProcessSd = false;
};
