#!/bin/sh
#
# Test "or" followed by a negated parenthesized expression
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l user carol or ! \( user alice or user bob \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
