#!/bin/sh
#
# Test LDIF line folding where the continuation line adds nothing.
#

: ${CVTSUDOERS=cvtsudoers}

# A continuation line holding a single space contributes no characters to
# the attribute it continues.  Use a variable so the space is preserved.
sp=' '

$CVTSUDOERS -c "" -i ldif -b "ou=SUDOers,dc=sudo,dc=ws" -f sudoers <<EOF
dn: cn=role1,ou=SUDOers,dc=sudo,dc=ws
objectClass: sudoRole
cn: role1
sudoUser: al
 ice
sudoHost: ALL
sudoCommand: ALL
sudoCommand: !/usr/bin/su
$sp
EOF
