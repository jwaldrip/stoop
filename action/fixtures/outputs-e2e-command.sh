#!/bin/sh
# The command the outputs workflow wraps. Its bytes carry the workflow run's id, so a bundle found
# in the cache can only have been saved by this run. The marker records that the command ran.
set -eu
mkdir -p out/sub
printf 'run %s\n' "$E2E_TOKEN" > out/a
printf 'second file\n' > out/sub/b
chmod +x out/sub/b
ln -s a out/link
printf 'ran\n' >> .e2e-marker
