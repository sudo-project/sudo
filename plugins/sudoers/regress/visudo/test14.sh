#!/bin/sh
#
# Test that a TIMEOUT suffix may only be used once, largest unit first.
#

: ${VISUDO=visudo}

for t in 1d2h3m4s 1h30 90 10m 1d2d3h 1s2 1m2m 1h1d; do
    if echo "root ALL = TIMEOUT=$t ALL" | $VISUDO -qcf - 2>/dev/null; then
	echo "$t: valid"
    else
	echo "$t: invalid"
    fi
done

exit 0
