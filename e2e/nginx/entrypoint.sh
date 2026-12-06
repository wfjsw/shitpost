#!/bin/sh
# The generated nginx.conf points every upstream at 127.0.0.1:180NN, which is
# only true when all sixteen binaries share one host. In compose each port is
# a service, so rewrite the loopback address to the owning service name and
# keep the port.
set -eu

cp /etc/nginx/template.conf /etc/nginx/nginx.conf
prefix=${SERVICE_PREFIX:-}

rewrite() {
    sed -i "s|127\\.0\\.0\\.1:$1|$2:$1|g" /etc/nginx/nginx.conf
}

rewrite 18000 "${prefix}account"
rewrite 18001 "${prefix}appservice"
rewrite 18002 "${prefix}authentication"
rewrite 18003 "${prefix}directory"
rewrite 18004 "${prefix}discovery"
rewrite 18005 "${prefix}keys"
rewrite 18006 "${prefix}media"
rewrite 18007 "${prefix}moderation"
rewrite 18008 "${prefix}profile"
rewrite 18009 "${prefix}push"
rewrite 18010 "${prefix}room-events"
rewrite 18011 "${prefix}room-membership"
rewrite 18012 "${prefix}rooms"
rewrite 18013 "${prefix}sync"
rewrite 18014 "${prefix}third-party"
rewrite 18015 "${prefix}voip"
rewrite 18016 "${prefix}edge"

exec nginx -g 'daemon off;'
