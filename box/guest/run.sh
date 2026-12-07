#!/bin/bash
# Runs inside the box, from the payload the host attached to it. Everything it
# prints goes to the box's second serial port, which the host keeps as a file.
#
# It loads the images that came with the box (the box pulls nothing: it has no
# way out to pull from) and then tries every way out, once from the box itself
# and once from a container that the box's own Docker started. Only when every
# try came out right does it start the tool that came with the box. What the
# tool leaves in the folder out/ goes back to the host on a disk of its own.
set -u
cd /opt/bluefire || exit 1
echo "BOX start $(date -u +%FT%TZ)"
# What the box was given, before anything is loaded: its processors, its memory, and the room
# on its disk, which the guest system grew to the end of the boot disk before this started.
read -r room free <<< "$(df --block-size=1M --output=size,avail /var/lib/docker | tail -n 1)"
memory=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
echo "BOX SIZE processors=$(nproc) memory_mb=$memory disk_mb=$room free_mb=$free"
# The images come as one archive on a disk of their own, and Docker reads them straight from
# it: no copy of the archive is made on the box's disk, which needs room only for what Docker
# makes of them.
images=/dev/disk/by-id/virtio-bfimages
began=$SECONDS
if ! docker load --quiet --input "$images"; then
  echo "BOX ERROR the box's Docker could not load the images that came with it"
  exit 1
fi
read -r free <<< "$(df --block-size=1M --output=avail /var/lib/docker | tail -n 1)"
echo "BOX LOADED seconds=$((SECONDS - began)) bytes=$(blockdev --getsize64 "$images") free_mb=$free"
image="$(cat image.ref)"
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
  # The tool must have ended a little before the box's own time is up (tool/seconds, counted from
  # the start of this job), so that what it left is still brought out. It gets what is left of
  # that time now that the images are loaded and the tries are made.
  given=$(($(cat tool/seconds) - SECONDS))
  if [ "$given" -gt 0 ]; then
    echo "BOX TOOL started seconds=$given"
    timeout --kill-after=30 "$given" bash tool/start.sh || status=1
    echo "BOX TOOL ended status=$status"
  else
    echo "BOX ERROR the box's time was up before the tool could start: the load and the tries took $SECONDS seconds"
    status=1
  fi
fi
back=/dev/disk/by-id/virtio-bfout
if [ -n "$(ls -A out)" ] && [ -e "$back" ]; then
  left=$(find out -type f -printf '%s\n' | awk '{ bytes += $1; files += 1 } END { printf "%d bytes in %d file%s", bytes, files, files == 1 ? "" : "s" }')
  echo "BOX OUT the tool left $left, and the disk that brings them out holds $(blockdev --getsize64 "$back") bytes"
  # In the order of their names, so that which files fit does not hang on the order of a listing.
  # When they do not all fit, the archive stops where the disk ends, and the host takes every
  # file that was written whole before that.
  if ! tar --sort=name -cf "$back" -C out .; then
    echo "BOX ERROR not all that the tool left was written to the disk that brings it out: the files written whole before tar stopped come back, and no others"
  fi
fi
exit "$status"
