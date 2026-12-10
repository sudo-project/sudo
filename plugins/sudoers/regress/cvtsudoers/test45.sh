#!/bin/sh
#
# Test CSV quoting of a single-element list whose member contains a comma.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f csv <<EOF
Cmnd_Alias LS = /bin/ls a\,b
alice ALL = (ro\,ot) LS
EOF
