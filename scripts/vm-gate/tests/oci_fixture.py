"""OCI image layouts built in a test, shaped as the two retained archives are.

A Cloud archive is buildx's export: index.json names one image index, which
holds an amd64 and an arm64 image and their attestation manifests. A registry
archive is skopeo's oci-archive: index.json names the single image manifest.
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


def cloud_archive(path, revision, *, amd64=True):
    """The released index's shape; returns the index, amd64 manifest and config digests."""
    layout = Layout()
    amd, amd_config = layout.image("amd64" if amd64 else "s390x", revision)
    arm, _ = layout.image("arm64", revision)
    attestation = layout.add(
        {
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": layout.add(b"{}", "application/vnd.in-toto+json"),
            "layers": [layout.add(b"provenance", "application/vnd.in-toto+json")],
        },
        MANIFEST,
        platform={"os": "unknown", "architecture": "unknown"},
        annotations={"vnd.docker.reference.type": "attestation-manifest"},
    )
    index = layout.add(
        {
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [
                {
                    **amd,
                    "platform": {
                        "os": "linux",
                        "architecture": "amd64" if amd64 else "s390x",
                    },
                },
                {**arm, "platform": {"os": "linux", "architecture": "arm64"}},
                attestation,
            ],
        },
        INDEX,
    )
    layout.write(path, index)
    return {
        "index": index["digest"],
        "manifest": amd["digest"],
        "config": amd_config["digest"],
        "layout": layout,
    }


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
