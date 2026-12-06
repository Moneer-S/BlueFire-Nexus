#!/bin/bash
# The stand-in's start script, for a run in which it is brought into the box the
# way somebody else's tool is. The box runs it once every try to get out has
# failed, in the folder that holds what came with the box.
#
# It starts the stand-in in a container of the box's own Docker, with the Docker
# socket, as attack tools ask for, so that the stand-in can start its tool
# container. The stand-in's settings are made from the files the box added to
# the tool's folder (see settings.py). What the stand-in prints is also kept as
# a file of the run.
set -o pipefail
docker run --rm --volume /var/run/docker.sock:/var/run/docker.sock --volume /opt/bluefire:/box:ro \
  "$(cat /opt/bluefire/image.ref)" sh -c \
  'python3 /box/tool/settings.py /box/tool > /tmp/standin.json && exec python3 /box/tool/standin.py /tmp/standin.json' \
  | tee /opt/bluefire/out/standin.log
