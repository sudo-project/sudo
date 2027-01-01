#!/bin/sh
#
# Test lexer corner cases: digest names used as a user name, IPv6
# addresses, DOS line endings and a comment that starts with "#-".
#

: ${TESTSUDOERS=testsudoers}

exec 2>&1

echo "Testing a user named like a digest type:"
echo ""
$TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<'EOF'
sha224, sha256, sha384, sha512 ALL = ALL
root ALL = ALL
EOF

echo ""
echo "Testing IPv6 addresses:"
echo ""
$TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<'EOF'
Defaults@::1 !lecture
root ::ffff:192.0.2.1, 2001:db8::192.0.2.1 = /bin/cat
root ALL = ALL
EOF

echo ""
echo "Testing DOS line endings:"
echo ""
printf 'root ALL = /bin/ls\r\n' | \
    $TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls

echo ""
echo "Testing a comment:"
echo ""
$TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<'EOF'
#-
root ALL = ALL
EOF

echo ""
echo "Testing a quoted include file with an escape:"
echo ""
$TESTSUDOERS -h nohost -p ${TESTDIR}/passwd -P ${TESTDIR}/group \
    root /bin/ls <<'EOF'
@include "%h.nonexistent"
root ALL = ALL
EOF

exit 0
