#!/bin/sh
# Every section in the .conf file counts.  One more than there is room
# for stops the server from starting, it is not left out in silence.
set -ex

mkdir -p limits
echo 'limits' > limits/index.html

conf()
{
    for port in $1; do
	echo "server s$port {"
	echo "    port = $port"
	i=0
	while [ $i -lt "$2" ]; do
	    echo "    redirect \"/old$i/**\" {"
	    echo "        location = \"http://localhost:$port/index.html\""
	    echo "    }"
	    i=$((i + 1))
	done
	echo "}"
    done > limits.conf
}

conf "8101 8102 8103" 3
../src/merecat -f limits.conf -n limits &
pid=$!
trap 'kill $pid 2>/dev/null || true; rm -rf limits limits.conf' EXIT
sleep 1

for port in 8101 8102 8103; do
    curl -s http://127.0.0.1:$port/index.html | grep '^limits$'
    curl -s -o /dev/null -D - http://127.0.0.1:$port/old2/x | grep -i "^Location: http://localhost:$port/"
done
kill $pid
wait $pid || true

conf "8101" 9
! timeout 5 ../src/merecat -f limits.conf -n limits

conf "8101 8102 8103 8104 8105 8106 8107 8108 8109" 0
! timeout 5 ../src/merecat -f limits.conf -n limits
