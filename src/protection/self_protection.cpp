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
#include <QString>

#include <cstdint>
#include <vector>

namespace
{
    struct ScopedSids
    {
        PSID everyone = nullptr;
        PSID users = nullptr;
        PSID system = nullptr;
        PSID admins = nullptr;
        PSID currentUser = nullptr;

        ~ScopedSids()
        {
            if (everyone) FreeSid(everyone);
            if (users) FreeSid(users);
            if (system) FreeSid(system);
            if (admins) FreeSid(admins);
            if (currentUser) LocalFree(currentUser);
        }

        bool init()
        {
            SID_IDENTIFIER_AUTHORITY worldAuth = SECURITY_WORLD_SID_AUTHORITY;
            SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;

            AllocateAndInitializeSid(&worldAuth, 1, SECURITY_WORLD_RID,
                0, 0, 0, 0, 0, 0, 0, &everyone);
            AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                0, 0, 0, 0, 0, 0, 0, &system);
            AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins);
            AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &users);

            HANDLE token = nullptr;
            if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
                DWORD length = 0;
                GetTokenInformation(token, TokenUser, nullptr, 0, &length);
                if (length > 0) {
                    std::vector<BYTE> buffer(length);
                    if (GetTokenInformation(token, TokenUser, buffer.data(), length, &length)) {
                        const auto* tu = reinterpret_cast<TOKEN_USER*>(buffer.data());
                        if (tu->User.Sid && IsValidSid(tu->User.Sid)) {
                            const DWORD sidLen = GetLengthSid(tu->User.Sid);
                            currentUser = LocalAlloc(LMEM_FIXED, sidLen);
                            if (currentUser)
                                memcpy(currentUser, tu->User.Sid, sidLen);
                        }
                    }
                }
                CloseHandle(token);
            }

            return everyone && system && admins && users;
        }

        bool hasCurrentUser() const { return currentUser != nullptr; }
    };

    // Build a DACL that denies terminate/write/thread-creation to Everyone,
    // but allows full access to SYSTEM and Administrators (and the current user).
    bool applyProcessDacl()
    {
        HANDLE process = GetCurrentProcess();
        ScopedSids sids;
        if (!sids.init())
            return false;

        std::vector<EXPLICIT_ACCESSW> ea;

        EXPLICIT_ACCESSW deny{};
        deny.grfAccessPermissions = PROCESS_TERMINATE | PROCESS_VM_WRITE
            | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION;
        deny.grfAccessMode = DENY_ACCESS;
        deny.grfInheritance = NO_INHERITANCE;
        deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        deny.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        deny.Trustee.ptstrName = static_cast<LPWSTR>(sids.everyone);
        ea.push_back(deny);

        EXPLICIT_ACCESSW sys{};
        sys.grfAccessPermissions = PROCESS_ALL_ACCESS;
        sys.grfAccessMode = GRANT_ACCESS;
        sys.grfInheritance = NO_INHERITANCE;
        sys.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        sys.Trustee.TrusteeType = TRUSTEE_IS_USER;
        sys.Trustee.ptstrName = static_cast<LPWSTR>(sids.system);
        ea.push_back(sys);

        EXPLICIT_ACCESSW adm{};
        adm.grfAccessPermissions = PROCESS_ALL_ACCESS;
        adm.grfAccessMode = GRANT_ACCESS;
        adm.grfInheritance = NO_INHERITANCE;
        adm.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        adm.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
        adm.Trustee.ptstrName = static_cast<LPWSTR>(sids.admins);
        ea.push_back(adm);

        if (sids.hasCurrentUser()) {
            EXPLICIT_ACCESSW me{};
            me.grfAccessPermissions = PROCESS_ALL_ACCESS;
            me.grfAccessMode = GRANT_ACCESS;
            me.grfInheritance = NO_INHERITANCE;
            me.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            me.Trustee.TrusteeType = TRUSTEE_IS_USER;
            me.Trustee.ptstrName = static_cast<LPWSTR>(sids.currentUser);
            ea.push_back(me);
        }

        PACL acl = nullptr;
        const DWORD result = SetEntriesInAclW(
            static_cast<ULONG>(ea.size()), ea.data(), nullptr, &acl);

        bool ok = false;
        if (result == ERROR_SUCCESS && acl) {
            ok = SetSecurityInfo(
                process,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
        }

        if (acl)
            LocalFree(acl);

        return ok;
    }

    // Harden the executable on disk while allowing the owner to reset ACLs.
    // Only content modification and deletion are denied; WRITE_DAC / WRITE_OWNER
    // stay allowed so the owner (and the installer) can always restore permissions.
    bool protectExeFile()
    {
        const QString path = QCoreApplication::applicationFilePath();
        const std::wstring wpath = path.toStdWString();

        ScopedSids sids;
        if (!sids.init())
            return false;

        std::vector<EXPLICIT_ACCESSW> ea;

        EXPLICIT_ACCESSW deny{};
        deny.grfAccessPermissions = DELETE | FILE_WRITE_DATA
            | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;
        deny.grfAccessMode = DENY_ACCESS;
        deny.grfInheritance = NO_INHERITANCE;
        deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        deny.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        deny.Trustee.ptstrName = static_cast<LPWSTR>(sids.everyone);
        ea.push_back(deny);

        EXPLICIT_ACCESSW readExec{};
        readExec.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE;
        readExec.grfAccessMode = GRANT_ACCESS;
        readExec.grfInheritance = NO_INHERITANCE;
        readExec.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        readExec.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
        readExec.Trustee.ptstrName = static_cast<LPWSTR>(sids.users);
        ea.push_back(readExec);

        EXPLICIT_ACCESSW sys{};
        sys.grfAccessPermissions = FILE_ALL_ACCESS;
        sys.grfAccessMode = GRANT_ACCESS;
        sys.grfInheritance = NO_INHERITANCE;
        sys.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        sys.Trustee.TrusteeType = TRUSTEE_IS_USER;
        sys.Trustee.ptstrName = static_cast<LPWSTR>(sids.system);
        ea.push_back(sys);

        EXPLICIT_ACCESSW adm{};
        adm.grfAccessPermissions = FILE_ALL_ACCESS;
        adm.grfAccessMode = GRANT_ACCESS;
        adm.grfInheritance = NO_INHERITANCE;
        adm.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        adm.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
        adm.Trustee.ptstrName = static_cast<LPWSTR>(sids.admins);
        ea.push_back(adm);

        if (sids.hasCurrentUser()) {
            EXPLICIT_ACCESSW me{};
            me.grfAccessPermissions = FILE_ALL_ACCESS;
            me.grfAccessMode = GRANT_ACCESS;
            me.grfInheritance = NO_INHERITANCE;
            me.Trustee.TrusteeForm = TRUSTEE_IS_SID;
            me.Trustee.TrusteeType = TRUSTEE_IS_USER;
            me.Trustee.ptstrName = static_cast<LPWSTR>(sids.currentUser);
            ea.push_back(me);
        }

        PACL acl = nullptr;
        const DWORD result = SetEntriesInAclW(
            static_cast<ULONG>(ea.size()), ea.data(), nullptr, &acl);

        bool ok = false;
        if (result == ERROR_SUCCESS && acl) {
            ok = SetNamedSecurityInfoW(
                const_cast<LPWSTR>(wpath.c_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, acl, nullptr) == ERROR_SUCCESS;
        }

        if (acl)
            LocalFree(acl);

        return ok;
    }

    bool saveDacl(HANDLE handle, SE_OBJECT_TYPE type, LPCWSTR filePath,
                  std::vector<std::uint8_t>& outSd, bool& outProtected)
    {
        PSECURITY_DESCRIPTOR sd = nullptr;
        PACL dacl = nullptr;
        BOOL present = FALSE;

        DWORD err = 0;
        if (type == SE_FILE_OBJECT) {
            err = GetNamedSecurityInfoW(
                const_cast<LPWSTR>(filePath), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION, nullptr, nullptr,
                &dacl, nullptr, &sd);
        } else {
            err = GetSecurityInfo(
                handle, type, DACL_SECURITY_INFORMATION,
                nullptr, nullptr, &dacl, nullptr, &sd);
        }

        if (err != ERROR_SUCCESS || !sd)
            return false;

        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        GetSecurityDescriptorControl(sd, &control, &revision);
        outProtected = (control & SE_DACL_PROTECTED) != 0;

        const DWORD length = GetSecurityDescriptorLength(sd);
        outSd.resize(length);
        memcpy(outSd.data(), sd, length);
        LocalFree(sd);
        return true;
    }

    bool restoreDacl(HANDLE handle, SE_OBJECT_TYPE type, LPCWSTR filePath,
                     const std::vector<std::uint8_t>& sdBytes, bool daclProtected)
    {
        if (sdBytes.size() < sizeof(SECURITY_DESCRIPTOR))
            return false;

        // Work on a mutable copy because GetSecurityDescriptorDacl returns a pointer inside it.
        std::vector<std::uint8_t> copy = sdBytes;
        auto* sd = reinterpret_cast<PSECURITY_DESCRIPTOR>(copy.data());

        PACL dacl = nullptr;
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted))
            return false;

        PACL aclToApply = present ? dacl : nullptr;
        std::vector<std::uint8_t> rebuiltAcl;

        // When the original DACL inherited ACEs from its parent, pass only
        // the original explicit ACEs and UNPROTECTED_DACL_SECURITY_INFORMATION
        // so Windows re-creates the inherited ACEs from the parent (with their
        // INHERITED_ACE flags and canonical ordering intact). Passing the saved
        // inherited ACEs back as explicit ACEs would turn them into explicit
        // non-inherited entries.
        if (!daclProtected) {
            DWORD aclSize = sizeof(ACL) + 64;
            if (present && dacl) {
                for (DWORD i = 0; i < dacl->AceCount; ++i) {
                    LPVOID ace = nullptr;
                    if (GetAce(dacl, i, &ace) && ace) {
                        const auto* hdr = reinterpret_cast<const ACE_HEADER*>(ace);
                        if ((hdr->AceFlags & INHERITED_ACE) == 0)
                            aclSize += hdr->AceSize;
                    }
                }
            }

            rebuiltAcl.resize(aclSize, 0);
            aclToApply = reinterpret_cast<PACL>(rebuiltAcl.data());
            InitializeAcl(aclToApply, aclSize, ACL_REVISION);

            if (present && dacl) {
                for (DWORD i = 0; i < dacl->AceCount; ++i) {
                    LPVOID ace = nullptr;
                    if (GetAce(dacl, i, &ace) && ace) {
                        const auto* hdr = reinterpret_cast<const ACE_HEADER*>(ace);
                        if ((hdr->AceFlags & INHERITED_ACE) == 0)
                            AddAce(aclToApply, ACL_REVISION, MAXDWORD, ace, hdr->AceSize);
                    }
                }
            }
        }

        const DWORD flags = DACL_SECURITY_INFORMATION
            | (daclProtected ? PROTECTED_DACL_SECURITY_INFORMATION
                             : UNPROTECTED_DACL_SECURITY_INFORMATION);

        DWORD err = 0;
        if (type == SE_FILE_OBJECT) {
            err = SetNamedSecurityInfoW(
                const_cast<LPWSTR>(filePath), SE_FILE_OBJECT,
                flags, nullptr, nullptr, aclToApply, nullptr);
        } else {
            err = SetSecurityInfo(
                handle, type, flags, nullptr, nullptr,
                aclToApply, nullptr);
        }

        return err == ERROR_SUCCESS;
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

    saveOriginalDacls();
    hardenProcess();
    hardenFile();

    m_active.store(true);

    try {
        m_worker = std::thread([this]() { worker(); });
    } catch (...) {
        m_active.store(false);
        restoreOriginalDacls();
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
    m_cv.notify_all();

    if (m_worker.joinable())
        m_worker.join();

    // Restore file (and process) ACLs after the watchdog thread has stopped,
    // so the file is never left locked against updates or uninstall.
    restoreOriginalDacls();

    if (wasActive) {
        emit activeChanged();
        emit statusChanged(QStringLiteral("Self-Protection: stopped"));
    }
}

void SelfProtection::saveOriginalDacls()
{
    if (!m_hasSavedFileSd) {
        const std::wstring wpath =
            QCoreApplication::applicationFilePath().toStdWString();
        m_hasSavedFileSd = saveDacl(
            nullptr, SE_FILE_OBJECT, wpath.c_str(),
            m_savedFileSd, m_savedFileDaclProtected);
    }

    if (!m_hasSavedProcessSd) {
        m_hasSavedProcessSd = saveDacl(
            GetCurrentProcess(), SE_KERNEL_OBJECT, nullptr,
            m_savedProcessSd, m_savedProcessDaclProtected);
    }
}

void SelfProtection::restoreOriginalDacls()
{
    if (m_hasSavedFileSd) {
        const std::wstring wpath =
            QCoreApplication::applicationFilePath().toStdWString();
        restoreDacl(
            nullptr, SE_FILE_OBJECT, wpath.c_str(),
            m_savedFileSd, m_savedFileDaclProtected);
        m_hasSavedFileSd = false;
        m_savedFileSd.clear();
    }

    if (m_hasSavedProcessSd) {
        restoreDacl(
            GetCurrentProcess(), SE_KERNEL_OBJECT, nullptr,
            m_savedProcessSd, m_savedProcessDaclProtected);
        m_hasSavedProcessSd = false;
        m_savedProcessSd.clear();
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
    // Re-apply the DACLs periodically in case something strips them.
    // Use a condition variable so stop() wakes the thread immediately
    // instead of blocking shutdown for up to 10 seconds.
    std::unique_lock<std::mutex> lock(m_mutex);
    while (m_active.load()) {
        m_cv.wait_for(lock, std::chrono::seconds(10), [this]() {
            return !m_active.load();
        });

        if (!m_active.load())
            break;

        lock.unlock();
        applyProcessDacl();
        protectExeFile();
        lock.lock();
    }
}
