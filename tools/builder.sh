#!/bin/sh
# Entry point for Shipside's reusable builder, which runs its script with /bin/sh: hand over to the bash build step.
set -eu
exec bash "$(dirname "$0")/build.sh" "$@"
