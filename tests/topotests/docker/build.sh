#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Copyright 2018 Network Device Education Foundation, Inc. ("NetDEF")

cd "$(dirname "$0")"/../../../

<<<<<<< HEAD
exec $(command -v docker || command -v podman) build --pull \
		  --compress \
		  -t frrouting/topotests:latest \
=======
version=$1

if [ -z "$1" ]; then
	version="buster"
fi

exec docker build  \
		  -t debian/topotests:${version} \
		  -f docker/ubuntu20-ci/Dockerfile \
>>>>>>> 84a6c31f7a (Adding SRv6 topotest cases )
		  .
