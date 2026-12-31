#!/bin/sh
#
# Test digests in hex and base64 format, with and without padding.
# A base64 digest may consist of only hex characters.
#

: ${VISUDO=visudo}

hex=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
b64=AbCdEf0123456789AbCdEf0123456789AbCdEf01234

for d in $hex $b64 $b64= z${b64#?} ${hex%?} ${b64%?}; do
    if echo "root ALL = sha256:$d ALL" | $VISUDO -qcf - 2>/dev/null; then
	echo "$d: valid"
    else
	echo "$d: invalid"
    fi
done

exit 0
