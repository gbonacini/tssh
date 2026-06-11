#!/bin/bash

set -e

chmod +x ./src/tssh

source .env
set +a

./src/tssh -p 22 -l $USERNAME -d $HOST
