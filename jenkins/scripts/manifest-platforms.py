#!/usr/bin/env python3
"""manifest-platforms.py <manifest.json>: what cve-watch.sh scans of a published tag, from the manifest it resolves to.

An image index (OCI index or Docker manifest list): the lines "linux/amd64 <digest>" and "linux/arm64 <digest>" of
its two images; entries of any other platform (attestation manifests of other builders, other architectures) are left
out. A single image manifest: the line "image" (its architecture is in its config).
Exits 1 when the manifest cannot be read, or an index lacks one of the two images or has one twice (fail closed: a
multi-arch tag that lost an image must not be reported as clean, and the watch never reports an image it did not
scan).
"""
import json
import re
import sys

INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
PLATFORMS = ("linux/amd64", "linux/arm64")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def die(msg: str) -> None:
    print(f"manifest-platforms: {msg}", file=sys.stderr)
    sys.exit(1)


def main(argv: list[str]) -> None:
    if len(argv) != 2:
        die("usage: manifest-platforms.py <manifest.json>")
    try:
        with open(argv[1], encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        die(f"cannot read the manifest {argv[1]}: {e}")
    if not isinstance(doc, dict):
        die(f"{argv[1]} is not a manifest")
    if doc.get("mediaType") not in INDEX_TYPES and "manifests" not in doc:
        print("image")
        return
    found: dict[str, str] = {}
    for m in doc.get("manifests") or []:
        plat = (m or {}).get("platform") or {}
        name = f"{plat.get('os')}/{plat.get('architecture')}"
        if name not in PLATFORMS:
            continue
        if name in found:
            die(f"{argv[1]}: {name} is in the index twice")
        digest = m.get("digest", "")
        if not isinstance(digest, str) or not DIGEST.match(digest):
            die(f"{argv[1]}: {name} has the digest {digest!r}")
        found[name] = digest
    for name in PLATFORMS:
        if name not in found:
            die(f"{argv[1]}: no {name} image in the index")
    for name in PLATFORMS:
        print(name, found[name])


if __name__ == "__main__":
    main(sys.argv)
