#!/bin/bash
# Runs inside the box, from the payload the host attached to it. Everything it
# prints goes to the box's second serial port, which the host keeps as a file.
#
# It loads the images that came with the box (the box pulls nothing: it has no
# way out to pull from) and then tries every way out, once from the box itself
# and once from a container that the box's own Docker started. Only when every
# try came out right does it start the tool that came with the box. What the
# tool leaves in the folder out/ goes back to the host on the box's third disk.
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
mkdir -p out
if [ -f tool/start.sh ]; then
  # The tool has a time limit of its own, so that what it left is still brought out.
  timeout --kill-after=30 "$(cat tool/seconds)" bash tool/start.sh || status=1
  echo "BOX TOOL ended status=$status"
fi
if [ -n "$(ls -A out)" ] && [ -e /dev/disk/by-id/virtio-bfout ]; then
  tar -cf /dev/disk/by-id/virtio-bfout -C out . || echo "BOX ERROR what the tool left did not fit on the disk for it"
fi
exit "$status"
