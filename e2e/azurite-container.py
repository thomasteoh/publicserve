# Creates a container in Azurite (the Azure Storage emulator) for the store tests.
# Usage: python3 e2e/azurite-container.py <name>
import base64, hashlib, hmac, sys, urllib.request
from email.utils import formatdate
acct = "devstoreaccount1"
key = base64.b64decode("Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==")
name = sys.argv[1]
date = formatdate(usegmt=True)
version = "2021-08-06"
canon_headers = f"x-ms-date:{date}\nx-ms-version:{version}\n"
canon_resource = f"/{acct}/{acct}/{name}\nrestype:container"
sts = "PUT" + "\n" * 12 + canon_headers + canon_resource
sig = base64.b64encode(hmac.new(key, sts.encode(), hashlib.sha256).digest()).decode()
req = urllib.request.Request(f"http://127.0.0.1:10000/{acct}/{name}?restype=container", method="PUT", data=None,
    headers={"x-ms-date": date, "x-ms-version": version, "Authorization": f"SharedKey {acct}:{sig}", "Content-Length": "0"})
try:
    print(urllib.request.urlopen(req).status)
except urllib.error.HTTPError as e:
    print(e.code, e.read()[:300])
