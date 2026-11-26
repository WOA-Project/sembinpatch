# peeditor.py

from __future__ import annotations

from pathlib import Path

import lief

from exceptions import (
    FileWriteError,
    RvaResolutionError,
    SectionInjectionError,
)

from patchmodel import (
    SectionAdd,
)

from pe_layout import (
    validate_layout,
)

class PEEditor:

    def __init__(
        self,
        path: str | Path,
    ):

        self.path = str(path)

        self.binary = lief.parse(
            self.path
        )

        if self.binary is None:

            raise RuntimeError(
                f"Failed to parse PE: "
                f"{self.path}"
            )

    def validate_layout(
        self,
        expected_sections,
    ):

        validate_layout(
            self.binary,
            expected_sections,
        )

    def dump_section_layout(
        self,
    ):

        print()

        print(
            "Section Layout"
        )

        print(
            "================================"
        )

        for section in self.binary.sections:

            print(

                f"{section.name:8s} "

                f"RVA=0x{section.virtual_address:08x} "

                f"RAW=0x{section.pointerto_raw_data:08x} "

                f"VSZ=0x{section.virtual_size:08x} "

                f"RSZ=0x{len(section.content):08x}"

            )


    #
    # Information
    #

    def image_base(self) -> int:

        return self.binary.optional_header.imagebase

    def section_names(self) -> list[str]:

        return [
            s.name
            for s in self.binary.sections
        ]

    #
    # RVA Helpers
    #

    def rva_to_offset(
        self,
        rva: int,
    ) -> int:

        for section in self.binary.sections:

            start = (
                section.virtual_address
            )

            end = (
                start
                + max(
                    section.virtual_size,
                    len(section.content),
                )
            )

            if start <= rva < end:

                return (
                    section.pointerto_raw_data
                    + (rva - start)
                )

        raise RvaResolutionError(
            f"Unable to resolve RVA "
            f"{hex(rva)}"
        )

    #
    # Section Handling
    #

    def has_section(
        self,
        name: str,
    ) -> bool:

        for section in self.binary.sections:

            if section.name == name:

                return True

        return False

    def add_section(
        self,
        section_def: SectionAdd,
    ):

        if self.has_section(
            section_def.name
        ):

            raise SectionInjectionError(
                f"Section already exists: "
                f"{section_def.name}"
            )

        try:

            section = lief.PE.Section(
                section_def.name
            )

            section.content = list(
                section_def.contents
            )

            section.virtual_size = (
                section_def.virtual_size
            )

            section.characteristics = (
                section_def.characteristics
            )

            self.binary.add_section(
                section
            )

        except Exception as e:

            raise SectionInjectionError(
                f"Failed to add section "
                f"{section_def.name}: {e}"
            ) from e

    def add_sections(
        self,
        sections: list[SectionAdd],
    ):

        for section in sections:

            self.add_section(
                section
            )

    #
    # Lookup After Injection
    #

    def get_section(
        self,
        name: str,
    ):

        for section in self.binary.sections:

            if section.name == name:

                return section

        return None

    def section_rva(
        self,
        name: str,
    ) -> int:

        section = self.get_section(
            name
        )

        if section is None:

            raise SectionInjectionError(
                f"Section not found: "
                f"{name}"
            )

        return section.virtual_address

    #
    # Save
    #

    def save(
        self,
        path,
    ):

        try:

            config = (
                lief.PE.Builder.config_t()
            )

            builder = (
                lief.PE.Builder(
                    self.binary,
                    config,
                )
            )

            builder.build()

            builder.write(
                str(path)
            )

        except Exception as e:

            raise FileWriteError(
                f"Failed to write PE: {e}"
            ) from e