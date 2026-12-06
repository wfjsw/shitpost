#!/bin/sh
# B region is a reduced stack for migration tests. Route every upstream to A
# except the services the target region actually handles during the move.
set -eu
cp /etc/nginx/template.conf /etc/nginx/nginx.conf
rewrite() { sed -i "s|127\\.0\\.0\\.1:$1|$2:$1|g" /etc/nginx/nginx.conf; }
rewrite 18000 b-account
rewrite 18001 account
rewrite 18002 b-authentication
rewrite 18003 b-directory
rewrite 18004 b-discovery
rewrite 18005 keys
rewrite 18006 media
rewrite 18007 moderation
rewrite 18008 profile
rewrite 18009 push
rewrite 18010 b-room-events
rewrite 18011 room-membership
rewrite 18012 b-rooms
rewrite 18013 sync
rewrite 18014 third-party
rewrite 18015 voip
rewrite 18016 b-edge
exec nginx -g 'daemon off;'
