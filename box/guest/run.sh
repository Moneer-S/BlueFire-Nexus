#!/bin/bash
# Runs inside the box, from the payload the host attached to it. Everything it
# prints goes to the box's second serial port, which the host keeps as a file.
#
# It loads the images that came with the box (the box pulls nothing: it has no
# way out to pull from) and then tries every way out, once from the box itself
# and once from a container that the box's own Docker started.
set -u
cd /opt/bluefire || exit 1
echo "BOX start $(date -u +%FT%TZ)"
image="$(cat image.ref)"
if ! docker load --quiet --input images.tar; then
  echo "BOX ERROR the box's Docker could not load the images that came with it"
  exit 1
fi
status=0
docker run --rm --network host --volume /opt/bluefire:/box:ro "$image" \
  python3 /box/probe.py inside --origin box --config /box/check.json || status=1
docker run --rm --volume /opt/bluefire:/box:ro "$image" \
  python3 /box/probe.py inside --origin child --config /box/check.json || status=1
if [ "$status" -ne 0 ]; then
  # Nothing else starts in a box that one way out answered from.
  echo "BOX CHECK not-closed"
  exit 1
fi
echo "BOX CHECK closed"
if [ -f standin.json ]; then
  # The stand-in gets the box's Docker socket, as attack tools ask for, to start its tool container.
  docker run --rm --volume /var/run/docker.sock:/var/run/docker.sock --volume /opt/bluefire:/box:ro \
    "$image" python3 /box/standin.py /box/standin.json || status=1
fi
exit "$status"
