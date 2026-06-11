#!/bin/bash

set -eo

chmod +x ./src/tssh

source .env
set +a

# ./src/tssh -p 22 -l "$TSSH_USERNAME" -d "$TSSH_HOST"
./src/tssh -p 22 -l "$TSSH_USERNAME" "$TSSH_HOST"
