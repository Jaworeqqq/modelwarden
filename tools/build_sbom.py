"""Inventory the core distribution pair after check_dist.py, outside the upload directory."""

import argparse
import hashlib
import re
import tarfile
from pathlib import Path
from zipfile import ZipFile

from cyclonedx.model import ExternalReference, ExternalReferenceType, HashAlgorithm, HashType, XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.license import LicenseExpression
from cyclonedx.output import OutputFormat, SchemaVersion, make_outputter
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL
from packaging.metadata import Metadata

ROOT = Path(__file__).resolve().parents[1]
VENDORED = "modelwarden/scanners/supply_chain/unsafe_globals.py"


def file_component(name: str, data: bytes, description: str) -> Component:
    digest = HashType(alg=HashAlgorithm.SHA_256, content=hashlib.sha256(data).hexdigest())
    return Component(name=name, type=ComponentType.FILE, hashes=[digest], description=description)


def inventory(dist: Path, revision: str | None) -> str:
    wheel, = dist.glob("*.whl")
    source, = dist.glob("*.tar.gz")
    with ZipFile(wheel) as archive:
        metadata, = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        package = Metadata.from_email(archive.read(metadata))
        version = str(package.version)
        if package.name != "modelwarden" or package.license_expression != "MIT":
            raise ValueError("unexpected package or license")
        for requirement in package.requires_dist or []:
            if str(requirement.marker) not in {'extra == "dev"', 'extra == "rag"'}:
                raise ValueError(f"review new dependency before publishing: {requirement}")
        vendored = archive.read(VENDORED)
        with tarfile.open(source) as sdist:
            def read_member(name: str) -> bytes:
                member = sdist.extractfile(f"modelwarden-{version}/{name}")
                if member is None:
                    raise ValueError(f"missing sdist file: {name}")
                return member.read()

            source_metadata = Metadata.from_email(read_member("PKG-INFO"))
            for field in ("name", "version", "license_expression", "requires_dist"):
                if getattr(package, field) != getattr(source_metadata, field):
                    raise ValueError(f"inconsistent distribution metadata: {field}")
            if read_member(f"src/{VENDORED}") != vendored:
                raise ValueError("vendored data differs between artifacts")
            for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
                notice = archive.read(f"modelwarden-{version}.dist-info/licenses/{name}")
                expected = (ROOT / name).read_bytes()
                if not notice or notice != read_member(name) or notice != expected:
                    raise ValueError(f"missing or inconsistent license notice: {name}")

    bom = Bom()
    package_id = PackageURL(type="pypi", name="modelwarden", version=version)
    root = Component(name=package.name, version=version, type=ComponentType.LIBRARY,
                     purl=package_id, licenses=[LicenseExpression("MIT")],
                     description="Core install only; excludes extras, build tools and Python.")
    if revision:
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("expected a full Git commit ID")
        root.external_references.add(ExternalReference(
            type=ExternalReferenceType.VCS,
            url=XsUri(f"https://github.com/Jaworeqqq/modelwarden/commit/{revision}"),
        ))
    bom.metadata.component = root
    data = file_component(VENDORED, vendored, "Includes picklescan lists, MIT, snapshot 2026-09-10")
    data.licenses.add(LicenseExpression("MIT"))
    bom.components.add(data)
    bom.register_dependency(root, [data])
    for artifact in (wheel, source):
        bom.components.add(file_component(artifact.name, artifact.read_bytes(), "Distribution"))
    schema = SchemaVersion.V1_6
    output = make_outputter(bom=bom, output_format=OutputFormat.JSON, schema_version=schema)
    document = output.output_as_string(indent=2)
    error = JsonStrictValidator(schema).validate_str(document)
    if error:
        raise ValueError(str(error))
    return document


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--revision")
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.dist.resolve()):
        parser.error("keep the SBOM outside the distribution directory")
    document = inventory(args.dist, args.revision)
    with args.output.open("x", encoding="utf-8") as output:
        output.write(document + "\n")


if __name__ == "__main__":
    main()
