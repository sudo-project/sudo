#!/bin/sh
#
# Replay a session whose ttyout file is shorter than the timing file says
#

: ${SUDOREPLAY=sudoreplay}

cd $TESTDIR || exit 1
$SUDOREPLAY -d . truncated >/dev/null

# sudoreplay should exit with an error
if [ $? -eq 0 ]; then
    exit 1
else
    exit 0
fi
