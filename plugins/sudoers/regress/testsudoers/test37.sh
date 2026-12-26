#!/bin/sh
#
# Verify that the groups of the runas user are not treated as part of
# a negated Runas_Alias.
#

: ${TESTSUDOERS=testsudoers}

exec 2>&1

for group in wheel bin; do
    echo "Testing with runas group $group:"
    echo ""
    $TESTSUDOERS -u root -g $group -p ${TESTDIR}/passwd -P ${TESTDIR}/group \
	admin /bin/ls <<'EOF'
Runas_Alias NOTBIN = bin
admin ALL = (root : ALL, !NOTBIN) ALL
EOF
    echo ""
    $TESTSUDOERS -u root -g $group -p ${TESTDIR}/passwd -P ${TESTDIR}/group \
	admin /bin/ls <<'EOF'
Runas_Alias NOTBIN = bin
admin ALL = (root : !NOTBIN) ALL
EOF
    echo ""
done

exit 0
