#!/bin/sh
#
# Test matching a command with a digest when CHROOT is "*" but no root
# directory was specified by the user, or starts with a tilde.
# The home directory of bin is / in the test passwd file.
#

: ${TESTSUDOERS=testsudoers}

exec 2>&1

# The digest in the policy must match the command.
if command -v sha256sum >/dev/null 2>&1; then
    digest=`sha256sum < /bin/ls | cut -d' ' -f1`
elif command -v sha256 >/dev/null 2>&1; then
    digest=`sha256 < /bin/ls`
else
    digest=`openssl dgst -sha256 < /bin/ls | sed 's/^.* //'`
fi

for chroot in / '*' '~bin'; do
    echo "Testing CHROOT=$chroot:"
    $TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<EOF | tail -1
root ALL = CHROOT=$chroot sha256:$digest /bin/ls
EOF
done

echo "Testing runchroot=~bin:"
$TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<EOF | tail -1
Defaults runchroot=~bin
root ALL = sha256:$digest /bin/ls
EOF

# A command must still be denied if the path cannot be expanded.
echo "Testing CHROOT=~nosuchuser with a negated command:"
$TESTSUDOERS -p ${TESTDIR}/passwd -P ${TESTDIR}/group root /bin/ls <<'EOF' | tail -1
root ALL = ALL, CHROOT=~nosuchuser !/bin/ls
EOF

exit 0
