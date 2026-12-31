
#include <QAction>
#include <QApplication>
#include <QColor>
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QMessageBox>
#include <QMenu>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickWindow>
#include <QDateTime>
#include <QSettings>
#include <QSignalBlocker>
#include <QStyle>
#include <QSystemTrayIcon>
#include <QUrl>

#include "app/antiviruscontroller.h"
#include "realtime/realtime_protection.h"
#include "protection/canary_protection.h"
#include "protection/self_protection.h"
#include "protection/memory_scanner.h"

#include <chrono>
#include <cstdlib>
#include <thread>

#include <windows.h>

int main(int argc, char* argv[])
{
    qputenv("QT_QUICK_CONTROLS_STYLE", "Basic");

    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);

    // Show a notice for Russian-locale systems. Done after QApplication is
    // constructed so QMessageBox can render.
    {
        wchar_t locale[LOCALE_NAME_MAX_LENGTH]{};
        if (GetUserDefaultLocaleName(locale, LOCALE_NAME_MAX_LENGTH) > 0) {
            const QString loc = QString::fromWCharArray(locale);
            if (loc.startsWith(QStringLiteral("ru"), Qt::CaseInsensitive)) {
                QMessageBox::warning(
                    nullptr,
                    QStringLiteral("BladeAntivirus"),
                    QStringLiteral("This project is not supported within the territory of the Russian Federation. "
                                   "If you are from Russia, consider what your state is doing to our cities.")
                );
            }
        }
    }

    QCoreApplication::setApplicationName(
        QStringLiteral("BladeAntivirus"));

    // BLADE_VERSION comes from CMake (project VERSION) so the window, the
    // installer and the About page cannot drift apart again.
#ifdef BLADE_VERSION
    QCoreApplication::setApplicationVersion(
        QStringLiteral(BLADE_VERSION));
#else
    QCoreApplication::setApplicationVersion(
        QStringLiteral("0.0.0-dev"));
#endif

    QCoreApplication::setOrganizationName(
        QStringLiteral("BladeAntivirus"));

    const bool startHidden =
        app.arguments().contains(QStringLiteral("--background"));

    // Application icon.
    const QString appDir = QCoreApplication::applicationDirPath();
    QUrl logoUrl;

    for (const QString& name : {
             QStringLiteral("/logo.ico"),
             QStringLiteral("/logo.png")
        }) {
        if (QFileInfo::exists(appDir + name)) {
            if (app.windowIcon().isNull())
                app.setWindowIcon(QIcon(appDir + name));

            if (logoUrl.isEmpty() || name.endsWith(QStringLiteral(".png")))
                logoUrl = QUrl::fromLocalFile(appDir + name);
        }
    }

    QIcon trayIconImage = app.windowIcon();

    if (trayIconImage.isNull()) {
        trayIconImage =
            app.style()->standardIcon(QStyle::SP_ComputerIcon);
    }

    // Core objects.
    AntivirusController antivirusController;
    CanaryProtection canaryProtection;
    SelfProtection selfProtection;
    MemoryScanner memoryScanner;
    antivirusController.attachCanaryProtection(&canaryProtection);
    selfProtection.start();
    memoryScanner.start();

    // Restore original ACLs and stop background workers on clean exit.
    QObject::connect(
        &app, &QCoreApplication::aboutToQuit, &app,
        [&selfProtection, &canaryProtection, &memoryScanner]() {
            selfProtection.stop();
            canaryProtection.stop();
            memoryScanner.stop();
        });
    QQmlApplicationEngine engine;
    QQuickWindow* window = nullptr;

    const bool trayAvailable = QSystemTrayIcon::isSystemTrayAvailable();

    engine.rootContext()->setContextProperty(
        QStringLiteral("antivirusController"),
        &antivirusController);

    engine.rootContext()->setContextProperty(
        QStringLiteral("realtimeProtection"),
        antivirusController.realtimeProtection());

    engine.rootContext()->setContextProperty(
        QStringLiteral("canaryProtection"),
        &canaryProtection);

    engine.rootContext()->setContextProperty(
        QStringLiteral("memoryScanner"),
        &memoryScanner);

    engine.rootContext()->setContextProperty(
        QStringLiteral("logoUrl"),
        logoUrl);

    engine.rootContext()->setContextProperty(
        QStringLiteral("trayAvailable"),
        trayAvailable);

    const auto showWindow = [&window]() {
        if (!window)
            return;

        if (window->visibility() == QWindow::Minimized)
            window->showNormal();
        else
            window->show();

        window->raise();
        window->requestActivate();
        };

    // QML error handling.
    QObject::connect(
        &engine,
        &QQmlApplicationEngine::objectCreationFailed,
        &app,
        []() {
            qCritical() << "[BladeAntivirus] QML object creation failed";
            QCoreApplication::exit(1);
        },
        Qt::QueuedConnection);

    QObject::connect(
        &engine,
        &QQmlApplicationEngine::warnings,
        &app,
        [](const QList<QQmlError>& warnings) {
            for (const QQmlError& error : warnings)
                qWarning().noquote() << "[QML]" << error.toString();
        });

    // Load main QML window.
    engine.loadFromModule(
        QStringLiteral("BladeAntivirus"),
        QStringLiteral("Main"));

    if (engine.rootObjects().isEmpty()) {
        qCritical()
            << "[BladeAntivirus] No root QML object. Check QML warnings.";
        return 1;
    }

    window = qobject_cast<QQuickWindow*>(
        engine.rootObjects().constFirst());

    if (!window) {
        qCritical()
            << "[BladeAntivirus] Root QML object is not a QQuickWindow";
        return 1;
    }

    // Fully opaque window.
    window->setColor(QColor("#0B0E14"));

    // System tray.
    QMenu trayMenu;
    QSystemTrayIcon tray(trayIconImage);

    QObject::connect(
        &antivirusController, &AntivirusController::threatDetected,
        &app, [&tray](const QString& path, const QString& verdict, const QString& details) {
            tray.showMessage(
                verdict == "MALICIOUS"
                    ? QStringLiteral("Threat detected")
                    : QStringLiteral("Suspicious file"),
                QFileInfo(path).fileName() + QStringLiteral(": ") + details,
                verdict == "MALICIOUS"
                    ? QSystemTrayIcon::Critical
                    : QSystemTrayIcon::Warning,
                8000);
        });

    if (trayAvailable) {
        QAction* openAction =
            trayMenu.addAction(QStringLiteral("Open BladeAntivirus"));

        QAction* quickScanAction =
            trayMenu.addAction(QStringLiteral("Quick scan"));

        QAction* updateAction =
            trayMenu.addAction(QStringLiteral("Check for updates"));

        trayMenu.addSeparator();

        QAction* autostartAction =
            trayMenu.addAction(QStringLiteral("Start with Windows"));

        trayMenu.addSeparator();

        QAction* exitAction =
            trayMenu.addAction(QStringLiteral("Exit"));

        autostartAction->setCheckable(true);
        autostartAction->setChecked(antivirusController.startWithWindows());

        QObject::connect(
            autostartAction, &QAction::toggled, &antivirusController,
            [&antivirusController](bool enabled) {
                antivirusController.setStartWithWindows(enabled);
            });

        QObject::connect(
            &antivirusController, &AntivirusController::startWithWindowsChanged,
            autostartAction, [autostartAction, &antivirusController]() {
                const QSignalBlocker blocker(autostartAction);
                autostartAction->setChecked(antivirusController.startWithWindows());
            });

        QObject::connect(
            &trayMenu, &QMenu::aboutToShow, autostartAction,
            [autostartAction, &antivirusController]() {
                const QSignalBlocker blocker(autostartAction);
                autostartAction->setChecked(antivirusController.startWithWindows());
            });

        // Canary (ransomware decoy) alerts and memory-scanner indicators.
        QObject::connect(
            &canaryProtection, &CanaryProtection::canaryTriggered,
            &app, [&tray, trayAvailable](const QString& path, const QString& reason) {
                if (!trayAvailable)
                    return;
                tray.showMessage(
                    QStringLiteral("Ransomware canary triggered"),
                    QFileInfo(path).fileName() + QStringLiteral(": ") + reason,
                    QSystemTrayIcon::Critical,
                    12000);
            });

        qint64 lastMemoryToastMs = 0;
        QObject::connect(
            &memoryScanner, &MemoryScanner::threatFound,
            &app, [&tray, trayAvailable, &lastMemoryToastMs](quint32, const QString& processName, const QString& indicator) {
                if (!trayAvailable)
                    return;
                const qint64 now = QDateTime::currentMSecsSinceEpoch();
                if (lastMemoryToastMs != 0 && now - lastMemoryToastMs < 60000)
                    return;
                lastMemoryToastMs = now;
                tray.showMessage(
                    QStringLiteral("Suspicious process memory"),
                    processName + QStringLiteral(": ") + indicator,
                    QSystemTrayIcon::Warning,
                    10000);
            });

        QObject::connect(
            openAction, &QAction::triggered, &app, showWindow);

        QObject::connect(
            quickScanAction, &QAction::triggered, &app,
            [&antivirusController]() {
                antivirusController.startQuickScan();
            });

        QObject::connect(
            updateAction, &QAction::triggered, &app,
            [&antivirusController]() {
                antivirusController.checkUpdates();
            });

        QObject::connect(
            exitAction, &QAction::triggered,
            &app,
            [&app, &tray]() {
                tray.hide();
                // Failsafe: if shutdown hangs (e.g. a worker thread deadlock),
                // force the process to exit so the tray icon does not get stuck.
                std::thread([]() {
                    std::this_thread::sleep_for(std::chrono::seconds(4));
                    std::_Exit(0);
                }).detach();
                QCoreApplication::quit();
            });

        QObject::connect(
            &tray,
            &QSystemTrayIcon::activated,
            &app,
            [showWindow](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger ||
                    reason == QSystemTrayIcon::DoubleClick) {
                    showWindow();
                }
            });

        QObject::connect(
            &antivirusController,
            &AntivirusController::statusChanged,
            &tray,
            [&tray](const QString& message) {
                tray.setToolTip(
                    QStringLiteral("BladeAntivirus\n") +
                    message.left(100));
            });

        QObject::connect(
            &antivirusController,
            &AntivirusController::scanFinished,
            &tray,
            [&tray, &window](int, int detected, int) {
                if (detected > 0 && window && !window->isVisible()) {
                    tray.showMessage(
                        QStringLiteral("BladeAntivirus"),
                        QStringLiteral(
                            "Threats found: %1. Open the app for details.")
                        .arg(detected),
                        QSystemTrayIcon::Warning,
                        10000);
                }
            });

        tray.setContextMenu(&trayMenu);
        tray.setToolTip(QStringLiteral("BladeAntivirus"));
        tray.show();
    }

    // Show the window unless explicitly started in background
    // with an available system tray.
    if (!startHidden || !trayAvailable)
        showWindow();

    return app.exec();
}
