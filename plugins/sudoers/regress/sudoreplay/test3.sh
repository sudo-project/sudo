#!/bin/sh
#
# Test "or" followed by a parenthesized expression with more than one term
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l user nobody or \( user bob or user carol \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
