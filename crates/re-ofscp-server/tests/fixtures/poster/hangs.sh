#!/bin/sh
# A poster worker that never answers (tests/poster_worker.rs). It writes
# its pid beside itself, so the test, which runs a copy of it, can check
# that the process is gone after the timeout; `exec` keeps that pid.
echo $$ > "$0.pid"
exec /bin/sleep 60
