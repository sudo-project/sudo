#!/bin/sh
#
# Test "and" of two parenthesized expressions
#

: ${SUDOREPLAY=sudoreplay}

$SUDOREPLAY -d $TESTDIR/iolog -l \( user alice or user bob \) \( tty /dev/pts/2 or tty /dev/pts/3 \) | sed 's/^.* TSID=\([^ ]*\) ;.*$/\1/'

exit 0
