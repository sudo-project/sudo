#!/bin/sh
#
# Test a parenthesized expression nested after "or"
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l \( user nobody or \( user bob \) \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
