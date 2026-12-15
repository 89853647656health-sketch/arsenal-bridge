import json
import os
import sys

print(
    json.dumps(
        {
            "argv": sys.argv,
            "cwd": os.getcwd(),
            "env": sorted(os.environ),
        }
    )
)
