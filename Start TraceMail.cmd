@echo off
cd /d "%~dp0"
if not exist "out\index.html" (
 echo Production build missing. Run npm run build first.
 pause
 exit /b 1
)
echo Open http://127.0.0.1:4320 in a browser. Keep this window open while using TraceMail.
node scripts\serve.cjs
if errorlevel 1 pause
