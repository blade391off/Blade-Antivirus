using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

class BladeInstaller
{
    [STAThread]
    static void Main()
    {
        try
        {
            string installDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "BladeAntivirus");

            Directory.CreateDirectory(installDir);

            // Extract embedded zip resource
            var asm = Assembly.GetExecutingAssembly();
            string resourceName = "BladeAntivirus-1.5.zip";
            string tempZip = Path.Combine(Path.GetTempPath(), resourceName);

            using (var stream = asm.GetManifestResourceStream(resourceName))
            {
                if (stream == null)
                {
                    MessageBox.Show("Embedded resource not found.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                using (var fs = File.Create(tempZip))
                    stream.CopyTo(fs);
            }

            // Extract using PowerShell
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -Command \"Expand-Archive -Path '" + tempZip + "' -DestinationPath '" + installDir + "' -Force\"",
                UseShellExecute = false,
                CreateNoWindow = true
            };
            var proc = Process.Start(psi);
            proc.WaitForExit();
            File.Delete(tempZip);

            if (proc.ExitCode != 0)
            {
                MessageBox.Show("Extraction failed.", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // Create desktop shortcut
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            dynamic shell = Activator.CreateInstance(shellType);
            dynamic shortcut = shell.CreateShortcut(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "BladeAntivirus.lnk"));
            shortcut.TargetPath = Path.Combine(installDir, "BladeAntivirus.exe");
            shortcut.WorkingDirectory = installDir;
            shortcut.Save();

            MessageBox.Show(
                "BladeAntivirus installed to:\n" + installDir + "\n\nA shortcut has been created on your Desktop.",
                "Installation Complete",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);

            // Launch the app
            Process.Start(Path.Combine(installDir, "BladeAntivirus.exe"));
        }
        catch (Exception ex)
        {
            MessageBox.Show("Installation failed:\n" + ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}