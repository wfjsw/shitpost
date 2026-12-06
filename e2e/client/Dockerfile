FROM alpine:3.20

LABEL SHITPOST_E2E=1

# curl does the talking, jq reads the responses.
RUN apk add --no-cache curl jq postgresql-client

WORKDIR /flow
