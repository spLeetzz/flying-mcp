#!/bin/sh
# POSIX wrapper: ./run-public.sh --root ~/project   (Windows: run-public.ps1)
exec python3 "$(dirname "$0")/run_public.py" "$@" 2>/dev/null || exec python "$(dirname "$0")/run_public.py" "$@"
