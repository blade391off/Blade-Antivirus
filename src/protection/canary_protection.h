#pragma once

#include <QObject>
#include <QString>
#include <QStringList>

#include <atomic>
#include <thread>

// Ransomware canary protection: drops hidden decoy files into user folders and
// watches them with ReadDirectoryChangesW. Any modification, rename or deletion
// of a canary is treated as a ransomware attack and triggers an alert.
class CanaryProtection final : public QObject
{
    Q_OBJECT

        Q_PROPERTY(bool active READ active NOTIFY activeChanged)

public:
    explicit CanaryProtection(QObject* parent = nullptr);
    ~CanaryProtection() override;

    CanaryProtection(const CanaryProtection&) = delete;
    CanaryProtection& operator=(const CanaryProtection&) = delete;

    bool active() const;

    // Directories to protect (defaults to user Documents, Desktop, Pictures).
    Q_INVOKABLE bool start(const QStringList& directories = QStringList());
    Q_INVOKABLE void stop();

    // Re-create all canaries (call after a false positive or on demand).
    Q_INVOKABLE void refresh();

signals:
    void activeChanged();
    void statusChanged(const QString& status);
    void canaryTriggered(const QString& path, const QString& reason);

private:
    void worker();
    void dropCanaries(const QStringList& directories);
    void watchDirectory(const QString& directory);

    std::atomic_bool m_active{ false };
    std::thread m_worker;
    QStringList m_directories;
    QStringList m_canaryPaths;
};