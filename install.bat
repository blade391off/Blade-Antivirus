@echo off
setlocal
set "DIR=%~dp0"
set "INSTALL_DIR=%LOCALAPPDATA%\BladeAntivirus"
echo Installing BladeAntivirus to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
powershell -ExecutionPolicy Bypass -NoProfile -Command "Expand-Archive -Path '%DIR%BladeAntivirus-1.5.zip' -DestinationPath '%INSTALL_DIR%' -Force"
if %errorlevel% neq 0 (
    echo Extraction failed.
    exit /b 1
)
echo Creating desktop shortcut...
powershell -ExecutionPolicy Bypass -NoProfile -Command " = New-Object -ComObject WScript.Shell;  = .CreateShortcut('%USERPROFILE%\Desktop\BladeAntivirus.lnk'); .TargetPath = '%INSTALL_DIR%\BladeAntivirus.exe'; .WorkingDirectory = '%INSTALL_DIR%'; .Save()" 2>nul
echo.
echo Installation complete!
echo You can now run BladeAntivirus from your Desktop.
