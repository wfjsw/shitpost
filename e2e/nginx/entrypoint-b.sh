#!/bin/sh
# B is a full region in this harness; every upstream stays inside B.
set -eu
cp /etc/nginx/template.conf /etc/nginx/nginx.conf
rewrite() { sed -i "s|127\\.0\\.0\\.1:$1|$2:$1|g" /etc/nginx/nginx.conf; }
rewrite 18000 b-account
rewrite 18001 b-appservice
rewrite 18002 b-authentication
rewrite 18003 b-directory
rewrite 18004 b-discovery
rewrite 18005 b-keys
rewrite 18006 b-media
rewrite 18007 b-moderation
rewrite 18008 b-profile
rewrite 18009 b-push
rewrite 18010 b-room-events
rewrite 18011 b-room-membership
rewrite 18012 b-rooms
rewrite 18013 b-sync
rewrite 18014 b-third-party
rewrite 18015 b-voip
rewrite 18016 b-edge
exec nginx -g 'daemon off;'
