#!/usr/bin/env bash
cd "$(dirname "$0")"
export SIGNUP_INVITE_CODE="${SIGNUP_INVITE_CODE:-LOCAL-DEV-INVITE}"
echo "Local signup invite code: $SIGNUP_INVITE_CODE"
python3 server.py
