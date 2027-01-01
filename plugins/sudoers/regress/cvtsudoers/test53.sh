#!/bin/sh
#
# Test that a double quote in PRIVS and LIMITPRIVS is escaped.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f sudoers <<'EOF' | $CVTSUDOERS -c "" -f sudoers
root ALL = PRIVS="a\"b" LIMITPRIVS="c\"d" ALL
EOF

exit 0
