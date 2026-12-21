#!/bin/sh
#
# List all sessions
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
