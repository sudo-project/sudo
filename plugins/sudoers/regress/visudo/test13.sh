#!/bin/sh
#
# Test the limit on nested aliases.  There may be up to 128 levels.
#

: ${VISUDO=visudo}

nested_aliases()
{
    awk -v n="$1" 'BEGIN {
	for (i = 1; i < n; i++)
	    printf("User_Alias A%d = A%d\n", i, i + 1);
	printf("User_Alias A%d = root\n", n);
	print "A1 ALL = ALL";
    }'
}

nested_aliases 128 | $VISUDO -cf -
nested_aliases 129 | $VISUDO -cf -
nested_aliases 100000 | $VISUDO -cf - >/dev/null 2>&1
if [ $? -ne 1 ]; then
    echo "unexpected exit status for deeply nested aliases"
fi

exit 0
