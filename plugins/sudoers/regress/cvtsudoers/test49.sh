#!/bin/sh
#
# Test LDIF entries with multiple sudoNotBefore and sudoNotAfter values.
# The earliest sudoNotBefore and the last sudoNotAfter should be used.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -i ldif -f sudoers <<EOF
dn: cn=role1,ou=SUDOers,dc=sudo,dc=ws
objectClass: sudoRole
cn: role1
sudoUser: user1
sudoHost: ALL
sudoCommand: /bin/ls
sudoNotBefore: 20210101000000Z
sudoNotBefore: 20200101000000Z
sudoNotBefore: 20300101000000Z
sudoNotAfter: 20350101000000Z
sudoNotAfter: 20400101000000Z
sudoNotAfter: 20310101000000Z
EOF
