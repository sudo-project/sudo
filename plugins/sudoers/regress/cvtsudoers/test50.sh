#!/bin/sh
#
# Test that sudoOrder values that are not finite are rejected.
#

: ${CVTSUDOERS=cvtsudoers}

for order in 3 nan 1 inf; do
    cat <<EOF
dn: cn=role_$order,ou=SUDOers,dc=sudo,dc=ws
objectClass: sudoRole
cn: role_$order
sudoUser: user1
sudoHost: ALL
sudoCommand: /bin/$order
sudoOrder: $order

EOF
done | $CVTSUDOERS -c "" -i ldif -f sudoers

# cvtsudoers should exit with an error
if [ $? -eq 0 ]; then
    exit 1
else
    exit 0
fi
