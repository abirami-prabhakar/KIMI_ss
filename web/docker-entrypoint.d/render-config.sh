#!/bin/sh
set -eu
export PORT="${PORT:-8080}"
envsubst '${API_ORIGIN} ${PORT}' < /etc/nginx/conf.d.src/default.conf.tmpl > /etc/nginx/conf.d/default.conf
