#!/bin/sh
set -eu
set -f

set -- ${SSH_ORIGINAL_COMMAND:-}
if [ "$#" -ne 4 ] ||
	[ "$1" != "sudo" ] ||
	[ "$2" != "-n" ] ||
	[ "$3" != "/usr/local/sbin/cpa-fork-deploy" ]
then
	printf '%s\n' "refusing non-deployment SSH command" >&2
	exit 64
fi

if ! printf '%s\n' "$4" | /usr/bin/grep -Eq '^cpa-fork:git-[0-9a-f]{40}$'; then
	printf '%s\n' "refusing invalid image tag" >&2
	exit 65
fi

exec /usr/bin/sudo -n /usr/local/sbin/cpa-fork-deploy "$4"
