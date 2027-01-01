#!/bin/sh
#
# Test that undefined aliases are reported when they are only used in
# a Defaults binding or in the definition of an unused alias.
#

: ${VISUDO=visudo}

$VISUDO -csf - <<EOF
Defaults:USERS !lecture
Defaults@HOSTS !lecture
Defaults>RUNAS !lecture
Defaults!CMNDS !lecture
root ALL = ALL
EOF

$VISUDO -csf - <<EOF
User_Alias ADMINS = OPERATORS
root ALL = ALL
EOF

exit 0
