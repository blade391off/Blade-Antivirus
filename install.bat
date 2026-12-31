@echo off
setlocal
set "DIR=%~dp0"
set "INSTALL_DIR=%LOCALAPPDATA%\BladeAntivirus"
set "USER_DATA=%INSTALL_DIR%\BladeAntivirus"
set "USER_BACKUP=%TEMP%\BladeAntivirus-UserData-%RANDOM%%RANDOM%"
set "EXE_NAME=BladeAntivirus.exe"

echo Stopping running BladeAntivirus instances...
taskkill /F /T /IM %EXE_NAME% >nul 2>&1
timeout /t 1 /nobreak >nul 2>&1

if exist "%USER_DATA%" (
    move "%USER_DATA%" "%USER_BACKUP%" >nul 2>&1
)

if exist "%INSTALL_DIR%" (
    echo Resetting file permissions on previous installation...
    icacls "%INSTALL_DIR%" /setowner "*S-1-5-32-544" /T /C /Q >nul 2>&1
    icacls "%INSTALL_DIR%" /reset /T /C /Q >nul 2>&1
    icacls "%INSTALL_DIR%" /grant "*S-1-5-32-544:F" /T /C /Q >nul 2>&1
    rmdir /s /q "%INSTALL_DIR%" >nul 2>&1
)

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
echo Installing BladeAntivirus to %INSTALL_DIR%...
powershell -ExecutionPolicy Bypass -NoProfile -Command "Expand-Archive -LiteralPath '%DIR%BladeAntivirus-1.5.zip' -DestinationPath '%INSTALL_DIR%' -Force"
if %errorlevel% neq 0 (
    echo Extraction failed.
    if exist "%USER_BACKUP%" move "%USER_BACKUP%" "%USER_DATA%" >nul 2>&1
    exit /b 1
)
if not exist "%INSTALL_DIR%\%EXE_NAME%" (
    echo Extraction failed: %EXE_NAME% not found after unpacking.
    if exist "%USER_BACKUP%" move "%USER_BACKUP%" "%USER_DATA%" >nul 2>&1
    exit /b 1
)

if exist "%USER_BACKUP%" (
    if exist "%USER_DATA%" rmdir /s /q "%USER_DATA%" >nul 2>&1
    move "%USER_BACKUP%" "%USER_DATA%" >nul 2>&1
)

echo Creating desktop shortcut...
powershell -ExecutionPolicy Bypass -NoProfile -Command "$s = New-Object -ComObject WScript.Shell; $l = $s.CreateShortcut('%USERPROFILE%\Desktop\BladeAntivirus.lnk'); $l.TargetPath = '%INSTALL_DIR%\%EXE_NAME%'; $l.WorkingDirectory = '%INSTALL_DIR%'; $l.IconLocation = '%INSTALL_DIR%\%EXE_NAME%,0'; $l.Save()"
echo.
echo Installation complete!
echo You can now run BladeAntivirus from your Desktop.
