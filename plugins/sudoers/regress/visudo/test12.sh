#!/bin/sh
#
# Test that includedir files with a '.' in the name are parsed
# and editor backup files are ignored.
#

: ${VISUDO=visudo}

TESTDIR="${TMPDIR:-/tmp}/sudo-visudo-test12.$$"
trap 'rm -rf "$TESTDIR"' 0 1 2 3 15
mkdir -p "$TESTDIR/sudoers.d" || exit 1

cat >"$TESTDIR/sudoers" <<EOF
#includedir $TESTDIR/sudoers.d
FOO ALL = ALL
EOF

cat >"$TESTDIR/sudoers.d/myrules.conf" <<EOF
User_Alias FOO = nobody
EOF

for file in .hidden myrules.conf~ myrules.conf.bak myrules.conf.orig myrules.conf.rej myrules.conf.swp; do
    cat >"$TESTDIR/sudoers.d/$file" <<EOF
this is not valid sudoers
EOF
done

$VISUDO -cf "$TESTDIR/sudoers" >"$TESTDIR/out" 2>&1 || exit 1
grep -q "myrules.conf: parsed OK" "$TESTDIR/out" || exit 1
