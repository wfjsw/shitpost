#!/bin/sh
# C is the pure standby region. Route its small service set locally and use A
# for everything else so nginx can start without a full second stack.
set -eu
cp /etc/nginx/template.conf /etc/nginx/nginx.conf
rewrite() { sed -i "s|127\\.0\\.0\\.1:$1|$2:$1|g" /etc/nginx/nginx.conf; }
rewrite 18000 account
rewrite 18001 appservice
rewrite 18002 c-authentication
rewrite 18003 c-directory
rewrite 18004 discovery
rewrite 18005 keys
rewrite 18006 media
rewrite 18007 moderation
rewrite 18008 profile
rewrite 18009 push
rewrite 18010 c-room-events
rewrite 18011 room-membership
rewrite 18012 c-rooms
rewrite 18013 c-sync
rewrite 18014 third-party
rewrite 18015 voip
rewrite 18016 c-edge
exec nginx -g 'daemon off;'
