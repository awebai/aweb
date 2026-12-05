"""OCI image layouts built in a test, shaped as the qualified exports are.

A registry archive is skopeo's oci-archive: index.json names the single image
manifest. A Cloud archive is the release export: index.json names the
release's image index, which lists a manifest per platform and an
attestation manifest for each.
"""

import hashlib
import io
import json
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"
REVISION_LABEL = "org.opencontainers.image.revision"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Layout:
    def __init__(self):
        self.blobs = {}

    def add(self, data, media_type, **extra):
        if not isinstance(data, bytes):
            data = json.dumps(data).encode()
        self.blobs[digest(data)] = data
        return {
            "mediaType": media_type,
            "digest": digest(data),
            "size": len(data),
            **extra,
        }

    def image(self, architecture, revision):
        config = self.add(
            {
                "os": "linux",
                "architecture": architecture,
                "config": {"Labels": {REVISION_LABEL: revision}},
            },
            CONFIG,
        )
        layer = self.add(f"layer {architecture} {revision}".encode(), LAYER)
        manifest = self.add(
            {
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": config,
                "layers": [layer],
            },
            MANIFEST,
        )
        return manifest, config

    def write(self, path, top):
        index = {"schemaVersion": 2, "mediaType": INDEX, "manifests": [top]}
        with tarfile.open(path, "w") as tar:
            for name, data in [
                ("oci-layout", b'{"imageLayoutVersion": "1.0.0"}'),
                ("index.json", json.dumps(index).encode()),
            ] + [
                ("blobs/sha256/" + d.split(":", 1)[1], data)
                for d, data in self.blobs.items()
            ]:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))


def registry_archive(path, revision, architecture="amd64"):
    """The qualified registry export's shape; returns its manifest and config digests."""
    layout = Layout()
    manifest, config = layout.image(architecture, revision)
    layout.write(path, manifest)
    return {
        "manifest": manifest["digest"],
        "config": config["digest"],
        "layout": layout,
    }


def attestation(layout, subject):
    """A buildx attestation manifest for one platform's manifest."""
    config = layout.add({"attests": subject["digest"]}, CONFIG)
    layer = layout.add(f"in-toto {subject['digest']}".encode(), LAYER)
    manifest = layout.add(
        {
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": config,
            "layers": [layer],
        },
        MANIFEST,
    )
    return {
        **manifest,
        "platform": {"os": "unknown", "architecture": "unknown"},
        "annotations": {
            "vnd.docker.reference.digest": subject["digest"],
            "vnd.docker.reference.type": "attestation-manifest",
        },
    }


def cloud_index(layout, members):
    """Add an image index listing members; returns its descriptor."""
    return layout.add(
        {"schemaVersion": 2, "mediaType": INDEX, "manifests": members}, INDEX
    )


def cloud_archive(path, revision, platforms=("amd64", "arm64")):
    """The Cloud release export's shape; returns its index, amd64 manifest and config."""
    layout = Layout()
    members, selected = [], {}
    for architecture in platforms:
        manifest, config = layout.image(architecture, revision)
        members.append(
            {**manifest, "platform": {"os": "linux", "architecture": architecture}}
        )
        selected.setdefault(architecture, (manifest, config))
    members += [attestation(layout, member) for member in list(members)]
    index = cloud_index(layout, members)
    layout.write(path, index)
    manifest, config = selected.get("amd64", (members[0], {"digest": None}))
    return {
        "index": index["digest"],
        "manifest": manifest["digest"],
        "config": config["digest"],
        "members": members,
        "layout": layout,
    }
