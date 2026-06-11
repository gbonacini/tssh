#!/bin/bash

set -e

chmod +x ./src/tssh

source .env
set +a

# ./src/tssh -p $TSSH_PORT -l "$TSSH_USERNAME" -d "$TSSH_HOST"
./src/tssh -p $TSSH_PORT -l "$TSSH_USERNAME" "$TSSH_HOST"
