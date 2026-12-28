@echo off
cd /d "%~dp0"
echo Starting CloudFuse Multi-Tenant Server...
if "%SIGNUP_INVITE_CODE%"=="" set SIGNUP_INVITE_CODE=LOCAL-DEV-INVITE
echo Local signup invite code: %SIGNUP_INVITE_CODE%
python server.py
pause
