@echo off
rem Starts the hotel network website and opens it in Chrome.
rem Close this window (or press Ctrl+C) to stop the website.
cd /d "%~dp0"
python run.py
if errorlevel 1 pause
