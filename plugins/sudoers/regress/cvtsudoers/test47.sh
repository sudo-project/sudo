#!/bin/sh
#
# Test that names containing a backslash and IPv6 addresses are
# preserved when converting sudoers to sudoers.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f sudoers <<'EOF'
Defaults exempt_group=DOM\\admins
DOM\\alice, %DOM\\admins ALL = (DOM\\svc) /usr/bin/id
bob ALL, !2001:db8::5, 2001:db8:1::/64 = /usr/bin/id
EOF
