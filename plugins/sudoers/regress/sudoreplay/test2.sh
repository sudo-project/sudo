#!/bin/sh
#
# Test "or" followed by a parenthesized expression
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l user alice or \( user bob \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
