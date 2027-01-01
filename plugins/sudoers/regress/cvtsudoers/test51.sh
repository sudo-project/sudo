#!/bin/sh
#
# Test that names are quoted such that they have the same meaning when
# the sudoers output is parsed again.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f sudoers <<'EOF' | $CVTSUDOERS -c "" -f sudoers
Defaults badpass_message="!WRONG!"
Defaults:!%wheel use_pty
Defaults@fe80::1 !use_pty
Defaults:DOMAIN\\user insults

User_Alias FOO = millert

# negated groups
ALL, !%wheel, !%#10, !%:ad\ group, !"%domain users" ALL = /bin/ls

# special characters
\!root, a\>b, %Admins\(EU\), DOMAIN\\user, "%DOMAIN\dom users" ALL = /bin/ls

# not a group, netgroup, uid or comment
\%foo, \+foo, \+foo\ bar, \#, #12 ALL = /bin/ls

# not reserved words, aliases, paths or regular expressions
root ALL = ("ALL", "FOO", FOO, "CWD", "/usr/bin/id", "^foo$") /bin/ls

# addresses are not names
root fe80::1, ::/0, !10.0.0.0/8, +netgroup, "HOST" = /bin/ls
EOF
