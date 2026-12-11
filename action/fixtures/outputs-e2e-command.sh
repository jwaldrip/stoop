#!/bin/sh
# The command the outputs workflow wraps. Its bytes carry the workflow run's id, so a bundle found
# in the cache can only have been saved by this run. The marker records that the command ran.
# A file named e2e-input is read when it is there: it is an input of the proof and changes the
# proof without changing a byte of the outputs.
set -eu
if [ -f e2e-input ]; then cat e2e-input > /dev/null; fi
mkdir -p out/sub
printf 'run %s\n' "$E2E_TOKEN" > out/a
printf 'second file\n' > out/sub/b
chmod +x out/sub/b
ln -s a out/link
printf 'ran\n' >> .e2e-marker
