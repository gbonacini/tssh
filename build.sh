#!/bin/bash

set -e

make -f makefile.dist

./configure

# ./configure WITH_LTO=yes

make clean
make

