#!/bin/bash

set -e

chmod +x ./src/tssh

./src/tssh -p 22 -l cnb-hi8-1jqqjmumq-001.5677690c-e083-4a1c-a3b7-e1157509e596-pqg -d cnb.space
