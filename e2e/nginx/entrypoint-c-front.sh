#!/bin/sh
set -eu
sed 's|http://edge:18016|http://c-edge:18016|' /etc/nginx/front.conf > /etc/nginx/conf.d/default.conf
exec nginx -g 'daemon off;'
