#!/bin/bash

set -euo pipefail

if [ -z "${BUILDKITE}" ]; then
	echo "This script doesn't appear to be running in buildkite" 1>&2
	echo "refusing to continue" 1>&2
	exit 1
fi

# make docs lints every manpage, and the lint looks up the system manpages we
# refer to, like fork(2). They are in manpages-dev.
sudo apt-get -o Acquire::Retries=5 update
sudo apt-get -o Acquire::Retries=5 install -y 				\
	make						\
	mandoc						\
	manpages-dev

# We generate every page in docs again and fail if a page changes, as when a
# manpage was changed and make docs was not run. make would not generate a page
# that is newer than its manpage, so we touch the manpages first. README.md is
# left alone as generating it needs html2markdown.The date in the footer of
# a page is the day it was generated and is not compared.
touch *.[3578]
make -o README.md docs
git add -N docs
if ! git diff --exit-code -I 'class="foot-date"' -- docs; then
	echo "docs is out of date, run make docs" 1>&2
	exit 1
fi
