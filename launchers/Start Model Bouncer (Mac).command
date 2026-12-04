#!/bin/bash
# Double-click to open the Model Bouncer window (uses the python3 that comes with macOS developer tools).
# People without Python should download "Model Bouncer.app" instead.
cd "$(dirname "$0")/.."
exec python3 -m modelbouncer gui
