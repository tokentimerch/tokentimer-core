"""Require a fresh HTTP-01 challenge without replacing the lab's Certbot account.

Pebble 2.8.0 can still reuse an authorization on a zero random draw when
PEBBLE_AUTHZREUSE=0. Retire only the two test names via the ACME client bundled
with Certbot. Keep all requests on the disposable CA and verify its TLS chain.
"""

import os
import sys
from pathlib import Path

import josepy
from acme import client, messages

NAMES = {"served.example.test", "www.served.example.test"}
host, state = {
    "compose": ("pebble:14000", Path("/state")),
    "systemd": ("localhost:14000", Path("/opt/tokentimer-agent/state")),
}[sys.argv[1]]
origin = f"https://{host}/"
os.environ["REQUESTS_CA_BUNDLE"] = sys.argv[2]


def local(url):
    if not url.startswith(origin):
        raise ValueError("expected a local Pebble URL")
    return url


(account,) = (state / "acme/certbot/config/accounts" / host / "dir").glob("*/regr.json")
reg = messages.RegistrationResource.json_loads(account.read_text())
local(reg.uri)
key = josepy.JWK.json_loads(account.with_name("private_key.json").read_text())
net = client.ClientNetwork(key, account=reg, timeout=10)
directory = client.ClientV2.get_directory(origin + "dir", net)
nonce_url = local(directory["newNonce"])
acme = client.ClientV2(directory, net)


def get(url):
    return net.post(local(url), None, new_nonce_url=nonce_url)


# A newer, reusable authorization can be on a later order page.
page = get(reg.uri).json()["orders"]
authzs = set()
while page:
    listing = get(page)
    for order in listing.json()["orders"]:
        authzs.update(get(order).json()["authorizations"])
    page = listing.links.get("next", {}).get("url")

retired = set()
for url in authzs:
    body = messages.Authorization.from_json(get(url).json())
    if body.status == messages.STATUS_VALID and body.identifier.value in NAMES:
        result = acme.deactivate_authorization(messages.AuthorizationResource(uri=url, body=body))
        if result.body.status != messages.STATUS_DEACTIVATED:
            raise RuntimeError("Pebble did not deactivate a site authorization")
        retired.add(body.identifier.value)
if "served.example.test" not in retired:
    raise RuntimeError("expected a valid authorization for the test site")
