"""A ClickOnce deployment on disk: what its manifests name, and the files beside them.

ClickOnce has no container. A deployment is a folder (or a web folder saved to disk) with

  <App>.application                      the deployment manifest: names the application manifest
  Application Files/<App>_1_0_0_0/
      <App>.exe.manifest                 the application manifest: every file with its size
      <App>.exe.deploy, ...              the files, with `.deploy` added when the publisher
                                         asked for it (mapFileExtensions)

Both manifests are XML (Microsoft's ClickOnce manifest reference). `read()` gives what one
names; `files()` follows a deployment manifest to its application manifest and finds each file
on disk, with or without `.deploy`. Nothing is fetched: a file that is not on disk is reported.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from xml.etree import ElementTree

MAX_MANIFEST = 4 * 1024 * 1024
MARK = "urn:schemas-microsoft-com:asm.v1"
HINTS = ("deployment", "entryPoint", "codebase=")


class ClickOnceError(Exception):
    """A manifest that cannot be read as one."""


@dataclass
class Manifest:
    kind: str  # deployment or application
    name: str = ""
    version: str = ""
    # (path with '/' separators, size or None), as the manifest names them
    files: list[tuple[str, int | None]] = field(default_factory=list)
    # A deployment manifest: the application manifest it names
    application: str | None = None
    # Where the publisher serves it from; shown, never fetched
    provider: str | None = None


def looks_like(head: bytes) -> bool:
    """A cheap test on a file's first bytes, UTF-8 or UTF-16."""
    for encoding in ("utf-8", "utf-16-le"):
        if MARK.encode(encoding) in head:
            return any(hint.encode(encoding) in head for hint in HINTS)
    return False


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _size(text: str | None) -> int | None:
    return int(text) if text and text.isdigit() else None


def read(data: bytes) -> Manifest:
    if len(data) > MAX_MANIFEST:
        raise ClickOnceError(f"a manifest of {len(data)} bytes: more than {MAX_MANIFEST}")
    # No ClickOnce manifest declares entities; one that does is refused, not expanded.
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data or "<!DOCTYPE".encode("utf-16-le") in data:
        raise ClickOnceError("the manifest declares a document type")
    try:
        root = ElementTree.fromstring(data)
    except ElementTree.ParseError as exc:
        raise ClickOnceError(f"not XML: {exc}") from None
    if _local(root.tag) != "assembly":
        raise ClickOnceError("the root element is not <assembly>")
    found = Manifest("application")
    for node in root:
        tag = _local(node.tag)
        if tag == "assemblyIdentity":
            found.name, found.version = node.get("name", ""), node.get("version", "")
        elif tag == "deployment":
            found.kind = "deployment"
            for child in node:
                if _local(child.tag) == "deploymentProvider":
                    found.provider = child.get("codebase")
        elif tag == "file" and node.get("name"):
            found.files.append((_path(node.get("name")), _size(node.get("size"))))
        elif tag == "dependency":
            for child in node:
                if _local(child.tag) == "dependentAssembly" and child.get("codebase"):
                    found.files.append((_path(child.get("codebase")), _size(child.get("size"))))
    if found.kind == "deployment":
        found.application = found.files[0][0] if found.files else None
    return found


def _path(name: str) -> str:
    return name.replace("\\", "/")


def _beside(folder: Path, relative: str) -> Path | None:
    """The file a manifest names, under the manifest's folder: as named, or with `.deploy`."""
    root = folder.resolve()
    for name in (relative, relative + ".deploy"):
        path = (root / name).resolve()
        if os.path.commonpath([root, path]) == str(root) and path.is_file():
            return path
    return None


def files(manifest_path: Path) -> tuple[Manifest, list[tuple[str, int | None, Path | None]]]:
    """The manifest, and each file of the application: its path, the size the manifest gives
    and where it is on disk (None: not there). A deployment manifest brings its application
    manifest along, with the application's files under that manifest's folder."""
    top = read(manifest_path.read_bytes())
    folder = manifest_path.parent
    if top.kind == "application":
        return top, [(path, size, _beside(folder, path)) for path, size in top.files]
    rows: list[tuple[str, int | None, Path | None]] = []
    if top.application:
        inner = _beside(folder, top.application)
        rows.append((top.application, top.files[0][1], inner))
        if inner is not None and inner.stat().st_size <= MAX_MANIFEST:
            base = os.path.dirname(top.application)
            for path, size in read(inner.read_bytes()).files:
                joined = f"{base}/{path}" if base else path
                rows.append((joined, size, _beside(folder, joined)))
    return top, rows
