#!/bin/sh
#
# Test that trailing garbage after the fractional part of a
# timespec value is rejected.
#

: ${VISUDO=visudo}

$VISUDO -cf - <<EOF2
Defaults timestamp_timeout=5.1234567890abc
EOF2

$VISUDO -cf - <<EOF2
Defaults timestamp_timeout=5.12345678901
EOF2

exit 0
