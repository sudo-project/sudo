#!/bin/sh
#
# Test that LDIF attributes may appear before the objectClass.
# LDAP does not guarantee the order of attributes in an entry.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -i ldif -f sudoers <<EOF
dn: ou=SUDOers,dc=sudo,dc=ws
ou: SUDOers
cn: not a role
sudoUser: nobody
sudoHost: ALL
sudoCommand: ALL
objectClass: organizationalUnit

dn: cn=defaults,ou=SUDOers,dc=sudo,dc=ws
cn: defaults
sudoOption: use_pty
objectClass: top
objectClass: sudoRole

dn: cn=role1,ou=SUDOers,dc=sudo,dc=ws
cn: role1
sudoUser: user1
sudoRunAsUser: www
sudoOption: noexec
objectClass: sudoRole
sudoHost: ALL
sudoCommand: /bin/ls
EOF
