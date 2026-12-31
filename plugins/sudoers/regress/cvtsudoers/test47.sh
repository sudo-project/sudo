#!/bin/sh
#
# Test that an empty sudoUser is rejected when parsing LDIF.
# An empty value is only valid for sudoRunAsUser.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -i ldif -b "ou=SUDOers,dc=sudo,dc=ws" <<EOF
dn: cn=role1,ou=SUDOers,dc=sudo,dc=ws
objectClass: sudoRole
cn: role1
sudoUser:
sudoUser: !
sudoHost: ALL
sudoCommand: ALL
EOF

# cvtsudoers should exit with an error
if [ $? -eq 0 ]; then
    exit 1
else
    exit 0
fi
