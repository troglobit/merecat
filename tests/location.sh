#!/bin/sh
# Verify location directive
set -ex

# Fetch from 8080:/.secret/path
echo "Pass 1/3"
curl -s -I http://localhost:8080/.secret/path/merecat.jpg | tee foo |grep "200 OK"
cat foo; rm foo

# But not from :8086
echo "Pass 2/3"
curl -s -I http://localhost:8086/.secret/path/merecat.jpg |tee foo | grep "404 Not Found"
cat foo; rm foo

# A location only gives access to its own path
echo "Pass 3/3"
curl -s -I --path-as-is http://localhost:8080/.secret/path/../index.html | tee foo | grep "400 Bad Request"
cat foo; rm foo
