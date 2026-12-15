import json
import sys

print(json.dumps({"argv": sys.argv, "stdin": sys.stdin.read()}))
