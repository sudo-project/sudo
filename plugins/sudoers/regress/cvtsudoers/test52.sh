#!/bin/sh
#
# Test that command line arguments are quoted such that they have the
# same meaning when the sudoers output is parsed again.
#

: ${CVTSUDOERS=cvtsudoers}

TAB=`printf '\t'`
sed "s/<TAB>/$TAB/" <<'EOF' | $CVTSUDOERS -c "" -f sudoers | $CVTSUDOERS -c "" -f sudoers
root ALL = /bin/echo a\<TAB>b
root ALL = /bin/echo a\\b c\\
root ALL = /bin/echo \* \\\* a\,b\:c\=d\#e
EOF
