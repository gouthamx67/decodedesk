#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    set -- serve --host 0.0.0.0 --port "${PORT:-8000}"
fi

exec decodedesk "$@"
