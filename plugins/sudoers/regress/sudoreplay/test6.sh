#!/bin/sh
#
# Test "or" between two parenthesized expressions
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l \( user alice \) or \( user bob \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
