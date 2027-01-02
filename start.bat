@echo off
rem ReconFlow quick start (Windows): double-click
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3.9+ is required & pause & exit /b 1)
echo Starting ReconFlow on http://127.0.0.1:8848/ ...
python app\server.py 8848
