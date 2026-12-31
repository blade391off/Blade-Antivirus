using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

class BladeInstaller
{
    private const string InstallDirName = "BladeAntivirus";
    private const string ExeName = "BladeAntivirus.exe";
    private const string ZipResourceName = "BladeAntivirus-1.5.zip";

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr tokenHandle, bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState, uint bufferLength,
        IntPtr previousState, IntPtr returnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle, uint objectType, uint securityInfo,
        IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

    private const uint WRITE_DAC = 0x00040000;
    private const uint SE_KERNEL_OBJECT = 6;
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    private static void EnablePrivilege(string privilegeName)
    {
        IntPtr token;
        const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        const uint TOKEN_QUERY = 0x0008;
        const uint SE_PRIVILEGE_ENABLED = 0x00000002;

        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
            return;

        try
        {
            LUID luid;
            if (!LookupPrivilegeValue(null, privilegeName, out luid))
                return;

            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };

            AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static void RunTool(string fileName, string arguments, int timeoutMs = 60000)
    {
        try
        {
            using (var p = Process.Start(new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true
            }))
            {
                if (p != null)
                    p.WaitForExit(timeoutMs);
            }
        }
        catch { }
    }

    // Removes a hardened process DACL (which denies PROCESS_TERMINATE to Everyone)
    // right before termination so an elevated installer can always stop the app.
    private static void StripProcessAcl(int pid)
    {
        IntPtr h = OpenProcess(WRITE_DAC, false, (uint)pid);
        if (h == IntPtr.Zero)
            return;

        try
        {
            SetSecurityInfo(h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        }
        catch { }
        finally
        {
            CloseHandle(h);
        }
    }

    private static void StopRunningInstances()
    {
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(ExeName)))
        {
            try
            {
                // Give a clean shutdown a chance to run (restores ACLs, saves state).
                try { p.CloseMainWindow(); } catch { }

                if (!p.WaitForExit(2500))
                {
                    StripProcessAcl(p.Id);
                    try { p.Kill(); } catch { }
                    try { p.WaitForExit(10000); } catch { }
                }
            }
            catch { }
            finally
            {
                try { p.Dispose(); } catch { }
            }
        }

        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(ExeName)))
        {
            try { StripProcessAcl(p.Id); } catch { }
            finally { try { p.Dispose(); } catch { } }
        }

        // Fallback in case a process is stuck or Kill was blocked.
        RunTool("taskkill.exe", "/F /T /IM " + ExeName, 15000);
        Thread.Sleep(500);
    }

    private static void ResetPermissions(string dir)
    {
        // Use well-known SIDs (locale-independent: works on Russian Windows too)
        // and icacls /setowner so no interactive takeown prompt can hang.
        RunTool("icacls.exe", "\"" + dir + "\" /setowner \"*S-1-5-32-544\" /T /C /Q", 120000);
        RunTool("icacls.exe", "\"" + dir + "\" /reset /T /C /Q", 120000);
        RunTool("icacls.exe", "\"" + dir + "\" /grant \"*S-1-5-32-544:F\" /T /C /Q", 120000);
    }

    private static void RemoveDirectoryWithRetries(string dir)
    {
        if (!Directory.Exists(dir))
            return;

        ResetPermissions(dir);

        for (int attempt = 1; attempt <= 6; ++attempt)
        {
            try
            {
                Directory.Delete(dir, true);
                return;
            }
            catch
            {
                if (attempt == 6)
                    throw;
                Thread.Sleep(750);
            }
        }
    }

    private static void CreateDesktopShortcut(string installDir)
    {
        Type shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType == null)
            return;

        dynamic shell = Activator.CreateInstance(shellType);
        string shortcutPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            InstallDirName + ".lnk");
        dynamic shortcut = shell.CreateShortcut(shortcutPath);
        shortcut.TargetPath = Path.Combine(installDir, ExeName);
        shortcut.WorkingDirectory = installDir;
        shortcut.IconLocation = Path.Combine(installDir, ExeName) + ",0";
        shortcut.Save();
    }

    private static void LaunchNonElevated(string exePath)
    {
        // Launching through the shell avoids running the antivirus elevated
        // when the installer itself is elevated by UAC.
        Process.Start(new ProcessStartInfo
        {
            FileName = "explorer.exe",
            Arguments = "\"" + exePath + "\"",
            UseShellExecute = false
        });
    }

    [STAThread]
    static void Main()
    {
        EnablePrivilege("SeDebugPrivilege");
        EnablePrivilege("SeTakeOwnershipPrivilege");
        EnablePrivilege("SeRestorePrivilege");

        string installDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            InstallDirName);
        string tempZip = Path.Combine(
            Path.GetTempPath(), "BladeAntivirus-" + Guid.NewGuid().ToString("N") + ".zip");
        // %LOCALAPPDATA%\BladeAntivirus\BladeAntivirus is AppLocalDataLocation and
        // holds database/hashes.txt, scan cache/history and database/quarantine.
        string userDataDir = Path.Combine(installDir, "BladeAntivirus");
        string userDataBackup = Path.Combine(
            Path.GetTempPath(), "BladeAntivirus-UserData-" + Guid.NewGuid().ToString("N"));
        bool userDataMoved = false;

        try
        {
            StopRunningInstances();

            if (Directory.Exists(userDataDir))
            {
                Directory.Move(userDataDir, userDataBackup);
                userDataMoved = true;
            }

            if (Directory.Exists(installDir))
                RemoveDirectoryWithRetries(installDir);

            Directory.CreateDirectory(installDir);

            // Extract embedded zip resource
            var asm = System.Reflection.Assembly.GetExecutingAssembly();
            using (var stream = asm.GetManifestResourceStream(ZipResourceName))
            {
                if (stream == null)
                {
                    MessageBox.Show("Embedded resource not found: " + ZipResourceName,
                        "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                using (var fs = File.Create(tempZip))
                    stream.CopyTo(fs);
            }

            // Extract using PowerShell
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command \"Expand-Archive -LiteralPath '" +
                    tempZip + "' -DestinationPath '" + installDir + "' -Force\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };

            int exitCode = -1;
            using (var proc = Process.Start(psi))
            {
                if (proc != null)
                {
                    if (!proc.WaitForExit(300000))
                    {
                        try { proc.Kill(); } catch { }
                        MessageBox.Show("Extraction timed out.", "Error",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return;
                    }
                    exitCode = proc.ExitCode;
                }
            }

            string installedExe = Path.Combine(installDir, ExeName);

            if (exitCode != 0 || !File.Exists(installedExe))
            {
                MessageBox.Show("Extraction failed. Exit code: " + exitCode,
                    "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            if (userDataMoved && Directory.Exists(userDataBackup))
            {
                if (Directory.Exists(userDataDir))
                    RemoveDirectoryWithRetries(userDataDir);
                Directory.Move(userDataBackup, userDataDir);
                userDataMoved = false;
            }

            CreateDesktopShortcut(installDir);

            MessageBox.Show(
                "BladeAntivirus installed to:\n" + installDir + "\n\nA shortcut has been created on your Desktop.",
                "Installation Complete",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);

            LaunchNonElevated(installedExe);
        }
        catch (Exception ex)
        {
            MessageBox.Show("Installation failed:\n" + ex.Message,
                "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            // Never lose quarantine / database / user state on a failed install.
            try
            {
                if (userDataMoved && Directory.Exists(userDataBackup)
                    && !Directory.Exists(userDataDir))
                {
                    if (!Directory.Exists(installDir))
                        Directory.CreateDirectory(installDir);
                    Directory.Move(userDataBackup, userDataDir);
                }
            }
            catch { }
            try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
        }
    }
}
