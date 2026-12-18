@echo off
cd /d "%~dp0"
if exist "bin\dissect-app.exe" (
    start "" "bin\dissect-app.exe"
    exit /b 0
)
if exist "bin\dissect.exe" (
    "bin\dissect.exe" ui
    pause
    exit /b 0
)
echo Built binaries not found in bin\.
echo Build with: go build -ldflags="-s -w -H=windowsgui -X main.version=v0.1.0" -o bin\dissect-app.exe ./cmd/dissect
pause
exit /b 1
