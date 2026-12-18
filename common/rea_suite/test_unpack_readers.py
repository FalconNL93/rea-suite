"""The readers `rea-suite unpack` owns, on samples made here (unpack_samples.py): the PE and ELF
facts detection needs, WiX Burn containers, the package in a Squirrel or Velopack Setup.exe,
ClickOnce manifests and pbzx streams. No tool is run and no real installer is read."""

from __future__ import annotations

import io
import struct
import tempfile
import unittest
from pathlib import Path

from rea_suite import clickonce, pbzx, squirrelpkg, unpack_probe, wixburn
from rea_suite import unpack_samples as samples

DEPLOYMENT = """<?xml version="1.0" encoding="utf-8"?>
<asmv1:assembly xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:asmv1="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity name="Notes.application" version="1.2.0.0" />
  <deployment install="true" mapFileExtensions="true">
    <deploymentProvider codebase="https://example.invalid/Notes.application" />
  </deployment>
  <dependency>
    <dependentAssembly dependencyType="install" codebase="Application Files\\Notes_1_2_0_0\\Notes.exe.manifest" size="900">
      <assemblyIdentity name="Notes.exe" version="1.2.0.0" />
    </dependentAssembly>
  </dependency>
</asmv1:assembly>
"""
APPLICATION = """<?xml version="1.0" encoding="utf-8"?>
<asmv1:assembly xmlns="urn:schemas-microsoft-com:asm.v2" xmlns:asmv1="urn:schemas-microsoft-com:asm.v1">
  <asmv1:assemblyIdentity name="Notes.exe" version="1.2.0.0" />
  <entryPoint><commandLine file="Notes.exe" parameters="" /></entryPoint>
  <dependency>
    <dependentAssembly dependencyType="preRequisite"><assemblyIdentity name="Microsoft.Windows.CommonLanguageRuntime" /></dependentAssembly>
  </dependency>
  <dependency>
    <dependentAssembly dependencyType="install" codebase="Notes.exe" size="5" />
  </dependency>
  <file name="Notes.exe.config" size="6" />
  <file name="..\\..\\..\\outside.txt" size="3" />
  <file name="gone.dll" size="9" />
</asmv1:assembly>
"""
SIDE_BY_SIDE = """<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly><assemblyIdentity name="Microsoft.Windows.Common-Controls" /></dependentAssembly></dependency>
</assembly>
"""


class Folder(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def probe(self, name: str, data: bytes) -> unpack_probe.Probe:
        path = self.root / name
        path.write_bytes(data)
        return unpack_probe.probe(path)


class Probes(Folder):
    def test_a_pe_gives_its_sections_resources_and_overlay(self) -> None:
        image = samples.pe([(".extra", b"x")], [("DATA", 131, b"zip"), (10, "SCRIPT", b"au3"), (10, 27, b"KA")], b"APPENDED")  # fmt: skip
        found = self.probe("a.exe", image)
        self.assertEqual([s.name for s in found.pe.sections], [".text", ".extra", ".rsrc"])
        self.assertEqual(found.read(found.overlay, 8), b"APPENDED")
        for key, data in ((("DATA", 131), b"zip"), ((10, "SCRIPT"), b"au3"), ((10, 27), b"KA")):
            resource = found.pe.resource(*key)
            self.assertEqual(found.read(resource.offset, resource.size), data)
        self.assertIsNone(found.pe.resource(10, 28))

    def test_a_pe_without_appended_data_has_no_overlay(self) -> None:
        self.assertIsNone(self.probe("a.exe", samples.pe()).overlay)

    def test_an_elf_image_ends_after_its_section_headers(self) -> None:
        found = self.probe("a.elf", samples.elf(after=b"hsqs"))
        self.assertEqual(found.read(found.elf_end, 4), b"hsqs")
        self.assertEqual(found.overlay, found.elf_end)

    def test_broken_headers_are_not_an_image(self) -> None:
        self.assertIsNone(self.probe("empty", b"").pe)
        self.assertIsNone(self.probe("short.exe", b"MZ").pe)
        far = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x7FFFFFFF)
        self.assertIsNone(self.probe("far.exe", far).pe)
        self.assertIsNone(self.probe("short.elf", b"\x7fELF\x02\x01").elf_end)
        beyond = bytearray(samples.elf())
        struct.pack_into("<Q", beyond, 0x28, 1 << 40)  # a section table past the end
        self.assertIsNone(self.probe("beyond.elf", bytes(beyond)).elf_end)

    def test_a_resource_directory_that_points_at_itself_ends(self) -> None:
        image = bytearray(samples.pe(resources=[(10, 1, b"x")]))
        base = self.probe("seed.exe", bytes(image)).pe.section(".rsrc").offset
        struct.pack_into("<I", image, base + 16 + 4, 0x80000000)  # the type's names: the root again
        self.assertEqual(self.probe("loop.exe", bytes(image)).pe.resources, [])

    def test_a_slice_reads_like_a_file(self) -> None:
        path = self.root / "blob"
        path.write_bytes(b"0123456789")
        with unpack_probe.Slice(path, 2, 5) as part:
            self.assertEqual(part.read(), b"23456")
            part.seek(-2, 2)
            self.assertEqual(part.read(10), b"56")
            part.seek(1)
            self.assertEqual((part.read(2), part.tell()), (b"34", 3))


class Burn(Folder):
    def bundle(self, signature: tuple[int, int] = (0, 0), version: int = 2) -> tuple[unpack_probe.Probe, bytes, bytes]:  # fmt: skip
        """A stub, then the interface container, a gap where a signature would be, and one
        attached container."""
        ux, attached = samples.cab("manifest.xml", b"<m/>"), samples.cab("app.msi", b"msi!")
        stub = len(samples.pe([(".wixburn", bytes(64))]))
        gap = bytes(signature[1])
        if signature[1]:
            signature = (stub + len(ux), signature[1])
        section = samples.burn_section(stub, [len(ux), len(attached)], signature, version)
        image = samples.pe([(".wixburn", section)], overlay=ux + gap + attached)
        return self.probe("bundle.exe", image), ux, attached

    def read(self, probe: unpack_probe.Probe, part: unpack_probe.Part) -> bytes:
        return probe.read(part.offset, part.size)

    def test_the_containers_follow_the_stub(self) -> None:
        probe, ux, attached = self.bundle()
        bundle = wixburn.read(probe)
        self.assertEqual([p.name for p in bundle["parts"]], ["ux.cab", "attached-1.cab"])
        self.assertEqual(self.read(probe, bundle["parts"][0]), ux)
        self.assertEqual(self.read(probe, bundle["parts"][1]), attached)
        self.assertEqual(bundle["bundle_id"], "03020100-0504-0706-0809-0a0b0c0d0e0f")

    def test_attached_containers_start_after_the_engines_signature(self) -> None:
        probe, _, attached = self.bundle(signature=(1, 48))
        self.assertEqual(self.read(probe, wixburn.read(probe)["parts"][1]), attached)

    def test_a_container_past_the_end_of_the_file_is_left_out(self) -> None:
        stub = len(samples.pe([(".wixburn", bytes(64))]))
        image = samples.pe([(".wixburn", samples.burn_section(stub, [8, 4000]))], overlay=b"MSCF1234")  # fmt: skip
        self.assertEqual([p.name for p in wixburn.read(self.probe("cut.exe", image))["parts"]], ["ux.cab"])  # fmt: skip

    def test_a_section_with_another_magic_is_refused(self) -> None:
        probe = self.probe("bad.exe", samples.pe([(".wixburn", bytes(64))]))
        self.assertTrue(wixburn.is_bundle(probe))
        with self.assertRaisesRegex(wixburn.BurnError, "starts with"):
            wixburn.read(probe)


class Squirrel(Folder):
    def test_squirrels_zip_is_the_data_resource_131(self) -> None:
        packed = samples.zip_of({"Update.exe": b"MZ", "RELEASES": b"r", "App-1.0.0-full.nupkg": b"n"})  # fmt: skip
        probe = self.probe("Setup.exe", samples.pe(resources=[("DATA", 131, packed), (10, 1, b"x")]))  # fmt: skip
        part = squirrelpkg.squirrel(probe)
        self.assertEqual(probe.read(part.offset, part.size), packed)
        self.assertIsNone(squirrelpkg.velopack(probe))

    def test_a_data_resource_that_is_no_zip_is_not_squirrel(self) -> None:
        probe = self.probe("Setup.exe", samples.pe(resources=[("DATA", 131, b"text")]))
        self.assertIsNone(squirrelpkg.squirrel(probe))

    def velopack(self, record: bytes, package: bytes) -> unpack_probe.Probe:
        return self.probe("Setup.exe", samples.pe([(".data", b"pad" + record)], overlay=package))

    def test_velopacks_record_names_the_appended_package(self) -> None:
        package = samples.zip_of({"App.nuspec": b"<package/>", "lib/app/App.exe": b"MZ"})
        offset = len(samples.pe([(".data", bytes(51))]))
        record = struct.pack("<qq", offset, len(package)) + squirrelpkg.VELOPACK_MARK
        part = squirrelpkg.velopack(self.velopack(record, package))
        self.assertEqual((part.offset, part.size), (offset, len(package)))

    def test_a_record_that_is_empty_or_points_outside_is_not_velopack(self) -> None:
        package = samples.zip_of({"a": b"b"})
        for offset, length in ((0, 0), (1 << 40, 10), (0x400, 4)):
            record = struct.pack("<qq", offset, length) + squirrelpkg.VELOPACK_MARK
            self.assertIsNone(squirrelpkg.velopack(self.velopack(record, package)))


class ClickOnce(Folder):
    def deployment(self) -> Path:
        """A deployment in site/, and a file one folder above it that a manifest reaches for."""
        site = self.root / "site"
        app = site / "Application Files" / "Notes_1_2_0_0"
        app.mkdir(parents=True)
        (site / "Notes.application").write_text(DEPLOYMENT, encoding="utf-8-sig")
        (app / "Notes.exe.manifest").write_text(APPLICATION, encoding="utf-8")
        (app / "Notes.exe.deploy").write_bytes(b"MZ123")
        (app / "Notes.exe.config.deploy").write_bytes(b"<conf>")
        (self.root / "outside.txt").write_bytes(b"out")
        return site / "Notes.application"

    def test_a_deployment_manifest_names_the_application_manifest(self) -> None:
        manifest = clickonce.read(DEPLOYMENT.encode())
        self.assertEqual((manifest.kind, manifest.name, manifest.version), ("deployment", "Notes.application", "1.2.0.0"))  # fmt: skip
        self.assertEqual(manifest.application, "Application Files/Notes_1_2_0_0/Notes.exe.manifest")
        self.assertEqual(manifest.provider, "https://example.invalid/Notes.application")

    def test_an_application_manifest_lists_its_files(self) -> None:
        manifest = clickonce.read(APPLICATION.encode())
        self.assertEqual(manifest.kind, "application")
        self.assertEqual(manifest.files[:2], [("Notes.exe", 5), ("Notes.exe.config", 6)])

    def test_the_files_are_found_beside_the_manifests_with_or_without_deploy(self) -> None:
        _, rows = clickonce.files(self.deployment())
        found = {path: source.name if source else None for path, _, source in rows}
        base = "Application Files/Notes_1_2_0_0"
        self.assertEqual(found[f"{base}/Notes.exe.manifest"], "Notes.exe.manifest")
        self.assertEqual(found[f"{base}/Notes.exe"], "Notes.exe.deploy")
        self.assertEqual(found[f"{base}/Notes.exe.config"], "Notes.exe.config.deploy")
        self.assertIsNone(found[f"{base}/gone.dll"])
        # a name that climbs out of the deployment's folder is never opened
        self.assertIsNone(found[f"{base}/../../../outside.txt"])

    def test_a_document_type_is_refused(self) -> None:
        bomb = b'<!DOCTYPE a [<!ENTITY b "c">]>' + APPLICATION.encode()
        with self.assertRaisesRegex(clickonce.ClickOnceError, "document type"):
            clickonce.read(bomb)

    def test_only_clickonce_manifests_look_like_one(self) -> None:
        self.assertTrue(clickonce.looks_like(DEPLOYMENT.encode()))
        self.assertTrue(clickonce.looks_like(APPLICATION.encode("utf-16-le")))
        self.assertFalse(clickonce.looks_like(SIDE_BY_SIDE.encode()))
        self.assertFalse(clickonce.looks_like(b"<html>deployment</html>"))


class PbzxStreams(unittest.TestCase):
    def test_packed_and_stored_chunks_give_the_archive(self) -> None:
        stream = samples.pbzx_stream([(b"070701" + b"a" * 5000, True), (b"stored tail", False)])
        out = io.BytesIO()
        self.assertEqual(pbzx.unpack(io.BytesIO(stream), out, 1 << 20), 5017)
        self.assertEqual(out.getvalue(), b"070701" + b"a" * 5000 + b"stored tail")

    def test_a_stream_that_stops_short_is_an_error(self) -> None:
        stream = samples.pbzx_stream([(b"a" * 100, False)])
        with self.assertRaisesRegex(pbzx.PbzxError, "stops"):
            list(pbzx.chunks(io.BytesIO(stream[:-10])))

    def test_another_magic_is_not_pbzx(self) -> None:
        with self.assertRaisesRegex(pbzx.PbzxError, "not a pbzx"):
            list(pbzx.chunks(io.BytesIO(b"xar!" + bytes(20))))

    def test_more_than_the_budget_stops_the_unpacking(self) -> None:
        stream = samples.pbzx_stream([(bytes(100_000), True)])
        with self.assertRaisesRegex(pbzx.PbzxError, "larger than"):
            pbzx.unpack(io.BytesIO(stream), io.BytesIO(), 1000)

    def test_a_chunk_that_claims_too_much_is_refused(self) -> None:
        stream = b"pbzx" + struct.pack(">QQQ", pbzx.MORE, 0, pbzx.MAX_CHUNK + 1)
        with self.assertRaisesRegex(pbzx.PbzxError, "more than"):
            list(pbzx.chunks(io.BytesIO(stream)))


if __name__ == "__main__":
    unittest.main()
