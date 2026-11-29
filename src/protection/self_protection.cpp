#include "self_protection.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <aclapi.h>

#include <QCoreApplication>
#include <QFile>

#include <atomic>
#include <chrono>
#include <thread>

namespace
{
    // Build a DACL that denies terminate/write/thread-creation to Everyone,
    // but allows full access to SYSTEM and Administrators.
    bool applyProcessDacl()
    {
        HANDLE process = GetCurrentProcess();

        // Well-known SIDs.
        PSID everyoneSid = nullptr;
        PSID systemSid = nullptr;
        PSID adminsSid = nullptr;

        SID_IDENTIFIER_AUTHORITY worldAuth = SECURITY_WORLD_SID_AUTHORITY;
        AllocateAndInitializeSid(&worldAuth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyoneSid);

        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &systemSid);
        AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminsSid);

        EXPLICIT_ACCESSW ea[3]{};

        // Deny dangerous access to Everyone.
        ea[0].grfAccessPermissions = PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION;
        ea[0].grfAccessMode = DENY_ACCESS;
        ea[0].grfInheritance = NO_INHERITANCE;
        ea[0].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[0].Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea[0].Trustee.ptstrName = static_cast<LPWSTR>(everyoneSid);

        // Allow full control to SYSTEM.
        ea[1].grfAccessPermissions = PROCESS_ALL_ACCESS;
        ea[1].grfAccessMode = GRANT_ACCESS;
        ea[1].grfInheritance = NO_INHERITANCE;
        ea[1].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[1].Trustee.TrusteeType = TRUSTEE_IS_USER;
        ea[1].Trustee.ptstrName = static_cast<LPWSTR>(systemSid);

        // Allow full control to Administrators.
        ea[2].grfAccessPermissions = PROCESS_ALL_ACCESS;
        ea[2].grfAccessMode = GRANT_ACCESS;
        ea[2].grfInheritance = NO_INHERITANCE;
        ea[2].Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea[2].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
        ea[2].Trustee.ptstrName = static_cast<LPWSTR>(adminsSid);

        PACL acl = nullptr;

        const DWORD result = SetEntriesInAclW(3, ea, nullptr, &acl);

        bool ok = false;

        if (result == ERROR_SUCCESS && acl) {
            ok = (SetSecurityInfo(
                process,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS);
        }

        if (acl)
            LocalFree(acl);

        FreeSid(everyoneSid);
        FreeSid(systemSid);
        FreeSid(adminsSid);

        return ok;
    }

    bool protectExeFile()
    {
        const QString path = QCoreApplication::applicationFilePath();
        const std::wstring wpath = path.toStdWString();

        PSID everyoneSid = nullptr;
        SID_IDENTIFIER_AUTHORITY worldAuth = SECURITY_WORLD_SID_AUTHORITY;
        AllocateAndInitializeSid(&worldAuth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &everyoneSid);

        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER;
        ea.grfAccessMode = DENY_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = static_cast<LPWSTR>(everyoneSid);

        PACL acl = nullptr;
        SetEntriesInAclW(1, &ea, nullptr, &acl);

        bool ok = false;

        if (acl) {
            ok = (SetNamedSecurityInfoW(
                const_cast<LPWSTR>(wpath.c_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS);
        }

        if (acl)
            LocalFree(acl);

        FreeSid(everyoneSid);
        return ok;
    }
}

SelfProtection::SelfProtection(QObject* parent)
    : QObject(parent)
{
}

SelfProtection::~SelfProtection()
{
    stop();
}

bool SelfProtection::active() const
{
    return m_active.load();
}

bool SelfProtection::start()
{
    if (m_active.load())
        return true;

    hardenProcess();
    hardenFile();

    m_active.store(true);

    try {
        m_worker = std::thread([this]() { worker(); });
    } catch (...) {
        m_active.store(false);
        emit statusChanged(QStringLiteral("Self-Protection: thread creation failed"));
        return false;
    }

    emit activeChanged();
    emit statusChanged(QStringLiteral("Self-Protection: active"));
    return true;
}

void SelfProtection::stop()
{
    const bool wasActive = m_active.exchange(false);

    if (m_worker.joinable())
        m_worker.join();

    if (wasActive) {
        emit activeChanged();
        emit statusChanged(QStringLiteral("Self-Protection: stopped"));
    }
}

void SelfProtection::hardenProcess()
{
    applyProcessDacl();
}

void SelfProtection::hardenFile()
{
    protectExeFile();
}

void SelfProtection::worker()
{
    // Re-apply the DACL periodically in case something strips it.
    while (m_active.load()) {
        applyProcessDacl();
        protectExeFile();

        std::this_thread::sleep_for(std::chrono::seconds(10));
    }
}