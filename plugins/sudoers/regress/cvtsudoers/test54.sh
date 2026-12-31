#!/bin/sh
#
# Test that wrapping long lines does not change quoted or escaped
# white space when the sudoers output is parsed again.
#

: ${CVTSUDOERS=cvtsudoers}

$CVTSUDOERS -c "" -f sudoers <<'EOF' | $CVTSUDOERS -c "" -f sudoers
Defaults badpass_message="That password is not correct, please try again.  Call the help desk"
%helpdesk, %operators, "%database admins", "%network admins", "%web server admins" ALL = ALL
%wheel ALL = /usr/bin/id, /usr/bin/who, /Library/Application\ Support/Example/bin/tool
%wheel ALL = /usr/bin/systemctl ^(start|stop|restart|reload) (httpd|nginx) (now|later)$
EOF
