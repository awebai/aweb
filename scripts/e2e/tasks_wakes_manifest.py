"""Print the manifest of the wakes harness's Tasks deployment.

Run inside the released Tasks image: its committed manifest, at this disposable
deployment's origin.
Usage: tasks_wakes_manifest.py
"""

import json
import os

from aweb_tasks import MANIFEST_PATH

manifest = json.loads(MANIFEST_PATH.read_text())
manifest["app"]["origin"] = os.environ["TASKS_WAKES_ORIGIN"]
print(json.dumps(manifest))
