@echo off
title QShield
cd /d "%~dp0"
echo Starting QShield... (keep this window open, close it to stop)
python guard.py app
pause
