#!/bin/sh
#
# Test escaping of characters that are special in a sudoers word.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f sudoers <<'EOF'
example\\alice, !%example\\admins ALL = ALL
EOF
