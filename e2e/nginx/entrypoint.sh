#!/bin/sh
# The generated nginx.conf points every upstream at 127.0.0.1:180NN, which is
# only true when all sixteen binaries share one host. In compose each port is
# a service, so rewrite the loopback address to the owning service name and
# keep the port.
set -eu

cp /etc/nginx/template.conf /etc/nginx/nginx.conf

rewrite() {
    sed -i "s|127\\.0\\.0\\.1:$1|$2:$1|g" /etc/nginx/nginx.conf
}

rewrite 18000 account
rewrite 18001 appservice
rewrite 18002 authentication
rewrite 18003 directory
rewrite 18004 discovery
rewrite 18005 keys
rewrite 18006 media
rewrite 18007 moderation
rewrite 18008 profile
rewrite 18009 push
rewrite 18010 room-events
rewrite 18011 room-membership
rewrite 18012 rooms
rewrite 18013 sync
rewrite 18014 third-party
rewrite 18015 voip

exec nginx -g 'daemon off;'
