# pe_rebuilder.py
#
# Direct editing of a PE image held in memory. No external PE library:
# every field is read and written at its documented offset.

from __future__ import annotations

import struct

from exceptions import (
    PatchApplyError,
    RvaResolutionError,
    SectionInjectionError,
)

from utils import (
    align_up,
)


PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

SECTION_HEADER_SIZE = 40

DIRECTORY_EXCEPTION = 3
DIRECTORY_SECURITY = 4

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080


class Section:

    __slots__ = (
        "name",
        "header_offset",
        "virtual_size",
        "virtual_address",
        "raw_size",
        "raw_offset",
        "characteristics",
    )

    def __init__(
        self,
        name,
        header_offset,
        virtual_size,
        virtual_address,
        raw_size,
        raw_offset,
        characteristics,
    ):
        self.name = name
        self.header_offset = header_offset
        self.virtual_size = virtual_size
        self.virtual_address = virtual_address
        self.raw_size = raw_size
        self.raw_offset = raw_offset
        self.characteristics = characteristics


class PERebuilder:

    def __init__(
        self,
        source,
    ):
        """
        source: a path, or the image bytes.
        """

        if isinstance(source, (bytes, bytearray)):

            self.path = None

            self.image = bytearray(source)

        else:

            self.path = source

            with open(source, "rb") as f:
                self.image = bytearray(f.read())

        if (
            len(self.image) < 0x40
            or self.image[:2] != b"MZ"
        ):
            raise PatchApplyError(
                "Not a PE file (no MZ header)"
            )

        pe_offset = self._u32(0x3C)

        if self.image[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PatchApplyError(
                "Not a PE file (no PE signature)"
            )

        if self.magic not in (PE32_MAGIC, PE32_PLUS_MAGIC):
            raise PatchApplyError(
                f"Unknown optional header magic "
                f"0x{self.magic:x}"
            )

    #
    # Raw access
    #

    def _u16(self, offset):
        return struct.unpack_from("<H", self.image, offset)[0]

    def _u32(self, offset):
        return struct.unpack_from("<I", self.image, offset)[0]

    def _set_u16(self, offset, value):
        struct.pack_into("<H", self.image, offset, value)

    def _set_u32(self, offset, value):
        struct.pack_into("<I", self.image, offset, value)

    #
    # Header layout
    #

    def _section_table_info(
        self,
    ):

        pe_offset = self._u32(0x3C)

        file_header = pe_offset + 4

        section_count = self._u16(file_header + 2)

        optional_size = self._u16(file_header + 16)

        optional_header = file_header + 20

        section_table = optional_header + optional_size

        return (
            pe_offset,
            file_header,
            optional_header,
            section_table,
            section_count,
        )

    @property
    def optional_header(self):
        return self._section_table_info()[2]

    @property
    def magic(self):
        return self._u16(self.optional_header)

    @property
    def is_pe32_plus(self):
        return self.magic == PE32_PLUS_MAGIC

    @property
    def data_directory_offset(self):
        #
        # The directories follow the fixed part of the optional
        # header, which is 16 bytes longer in PE32+.
        #
        return self.optional_header + (
            0x70 if self.is_pe32_plus else 0x60
        )

    @property
    def machine(self):
        return self._u16(self._section_table_info()[1])

    @property
    def section_alignment(self):
        return self._u32(self.optional_header + 0x20)

    @property
    def file_alignment(self):
        return self._u32(self.optional_header + 0x24)

    @property
    def size_of_headers(self):
        return self._u32(self.optional_header + 0x3C)

    #
    # Sections
    #

    def sections(self) -> list[Section]:

        (
            _pe_offset,
            _file_header,
            _optional_header,
            section_table,
            section_count,
        ) = self._section_table_info()

        result = []

        for i in range(section_count):

            sec = section_table + i * SECTION_HEADER_SIZE

            name = (
                bytes(self.image[sec:sec + 8])
                .rstrip(b"\0")
                .decode(errors="ignore")
            )

            (
                virtual_size,
                virtual_address,
                raw_size,
                raw_offset,
            ) = struct.unpack_from("<IIII", self.image, sec + 8)

            result.append(
                Section(
                    name,
                    sec,
                    virtual_size,
                    virtual_address,
                    raw_size,
                    raw_offset,
                    self._u32(sec + 36),
                )
            )

        return result

    def incomplete(self) -> list[str]:
        """
        What of the file the headers describe is not in it: a section
        whose raw data lies (partly) beyond the end of the file, or
        the certificate table (the one data directory that is a file
        offset; the others lie in sections or, in some hand-patched
        drivers, in none). Empty for a whole file. A cut-off file
        would be patched and written as broken as it came.
        """

        size = len(self.image)

        problems = []

        try:

            (
                _pe_offset,
                _file_header,
                optional_header,
                section_table,
                section_count,
            ) = self._section_table_info()

            if section_table + section_count * SECTION_HEADER_SIZE > size:
                return ["the section table lies beyond the end of the file"]

            sections = self.sections()

            directory_count = self._u32(
                optional_header + (0x6C if self.is_pe32_plus else 0x5C)
            )

            security = (
                self.get_data_directory(DIRECTORY_SECURITY)
                if directory_count > DIRECTORY_SECURITY
                else (0, 0)
            )

        except struct.error:

            return ["the headers lie beyond the end of the file"]

        for section in sections:

            if (
                section.raw_size
                and section.raw_offset + section.raw_size > size
            ):

                problems.append(
                    f"section {section.name}: its data (file offset "
                    f"0x{section.raw_offset:x}, 0x{section.raw_size:x} "
                    f"bytes) lies beyond the end of the file "
                    f"(0x{size:x} bytes)"
                )

        address, length = security

        # A file offset, not an RVA
        if address and length and address + length > size:

            problems.append(
                f"the certificate table (file offset 0x{address:x}, "
                f"0x{length:x} bytes) lies beyond the end of the file"
            )

        return problems

    def get_section(
        self,
        section_name: str,
    ) -> Section | None:

        for section in self.sections():

            if section.name == section_name:
                return section

        return None

    def _find_section(
        self,
        section_name: str,
    ) -> int:

        section = self.get_section(section_name)

        if section is None:
            raise PatchApplyError(
                f"{section_name} not found"
            )

        return section.header_offset

    def rva_to_offset(
        self,
        rva: int,
    ) -> int:

        for section in self.sections():

            start = section.virtual_address

            if start <= rva < start + section.raw_size:
                return section.raw_offset + (rva - start)

        raise RvaResolutionError(
            f"Unable to resolve RVA {hex(rva)}"
        )

    def raw_end(self) -> int:
        """
        End of the last section's data: where the overlay starts.
        """

        return max(
            (
                section.raw_offset + section.raw_size
                for section in self.sections()
            ),
            default=self.size_of_headers,
        )

    def image_end(self) -> int:
        """
        First free RVA after the last section, section aligned.
        """

        alignment = self.section_alignment

        return max(
            (
                align_up(
                    section.virtual_address
                    + max(section.virtual_size, 1),
                    alignment,
                )
                for section in self.sections()
            ),
            default=align_up(self.size_of_headers, alignment),
        )

    def set_section_rva(
        self,
        section_name: str,
        virtual_address: int,
    ):

        self._set_u32(
            self._find_section(section_name) + 12,
            virtual_address,
        )

    def set_section_virtual_size(
        self,
        section_name: str,
        virtual_size: int,
    ):

        self._set_u32(
            self._find_section(section_name) + 8,
            virtual_size,
        )

    def grow_section_virtual_size(
        self,
        section_name: str,
        minimum_size: int,
    ):

        sec = self._find_section(section_name)

        if minimum_size > self._u32(sec + 8):
            self._set_u32(sec + 8, minimum_size)

    def close_virtual_gaps(self) -> list[str]:
        """
        Extend the virtual size of every section that ends before the
        page its successor starts on, so that the sections cover the
        address space without holes. The Windows memory manager
        refuses to map an image that has such holes. The added pages
        hold zeros. Returns the names of the sections extended.
        """

        (
            _pe_offset,
            _file_header,
            optional_header,
            _section_table,
            _section_count,
        ) = self._section_table_info()

        alignment = self._u32(optional_header + 32)

        ordered = sorted(
            self.sections(),
            key=lambda s: s.virtual_address,
        )

        extended = []

        for section, following in zip(ordered, ordered[1:]):

            end = section.virtual_address + max(
                section.virtual_size,
                section.raw_size if section.virtual_size == 0 else 0,
            )

            end = (end + alignment - 1) // alignment * alignment

            if end < following.virtual_address:

                self._set_u32(
                    section.header_offset + 8,
                    following.virtual_address - section.virtual_address,
                )

                extended.append(section.name)

        return extended

    def add_section(
        self,
        name: str,
        contents: bytes,
        virtual_address: int,
        virtual_size: int,
        raw_size: int,
        characteristics: int,
    ) -> Section:
        """
        Append a section header and its data. The overlay must have
        been removed first; the data goes at the file-aligned end of
        the image.
        """

        (
            _pe_offset,
            file_header,
            _optional_header,
            section_table,
            section_count,
        ) = self._section_table_info()

        if self.get_section(name) is not None:
            raise SectionInjectionError(
                f"Section already exists: {name}"
            )

        encoded_name = name.encode()

        if len(encoded_name) > 8:
            raise SectionInjectionError(
                f"Section name too long: {name}"
            )

        header = section_table + section_count * SECTION_HEADER_SIZE

        first_data = min(
            (
                section.raw_offset
                for section in self.sections()
                if section.raw_size
            ),
            default=self.size_of_headers,
        )

        if header + SECTION_HEADER_SIZE > min(
            first_data,
            self.size_of_headers,
        ):
            raise SectionInjectionError(
                f"No room in the PE headers for "
                f"section {name}"
            )

        if any(self.image[header:header + SECTION_HEADER_SIZE]):
            raise SectionInjectionError(
                f"Header space for section {name} "
                f"is not empty"
            )

        if virtual_address % self.section_alignment:
            raise SectionInjectionError(
                f"{name}: RVA 0x{virtual_address:x} "
                f"is not section aligned"
            )

        if virtual_address < self.image_end():
            raise SectionInjectionError(
                f"{name}: RVA 0x{virtual_address:x} "
                f"overlaps an existing section"
            )

        if len(self.image) != self.raw_end():
            raise SectionInjectionError(
                "Overlay must be removed before "
                "adding a section"
            )

        raw_size = align_up(
            max(raw_size, len(contents)),
            self.file_alignment,
        )

        raw_offset = align_up(
            len(self.image),
            self.file_alignment,
        )

        self.image.extend(
            bytes(raw_offset - len(self.image))
        )

        self.image.extend(contents)

        self.image.extend(
            bytes(raw_size - len(contents))
        )

        struct.pack_into(
            "<8sIIIIIIHHI",
            self.image,
            header,
            encoded_name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            0,
            0,
            0,
            0,
            characteristics,
        )

        self._set_u16(file_header + 2, section_count + 1)

        return self.get_section(name)

    #
    # Byte restoration
    #

    def write(
        self,
        offset: int,
        data: bytes,
    ):

        if offset < 0 or offset + len(data) > len(self.image):
            raise PatchApplyError(
                f"Write outside the image at "
                f"offset 0x{offset:x}"
            )

        self.image[offset:offset + len(data)] = data

    def restore_patch_bytes(
        self,
        patch,
    ):
        self.write(patch.file_offset, patch.patched)

    def restore_section_bytes(
        self,
        raw_offset: int,
        data: bytes,
    ):
        self.write(raw_offset, data)

    #
    # Optional header fields
    #

    def recalculate_size_of_image(
        self,
    ):
        self.set_size_of_image(self.image_end())

    def set_size_of_image(
        self,
        size_of_image: int,
    ):
        self._set_u32(self.optional_header + 0x38, size_of_image)

    def get_size_of_code(self) -> int:
        return self._u32(self.optional_header + 0x04)

    def set_size_of_code(
        self,
        value: int,
    ):
        self._set_u32(self.optional_header + 0x04, value)

    def get_size_of_initialized_data(self) -> int:
        return self._u32(self.optional_header + 0x08)

    def set_size_of_initialized_data(
        self,
        value: int,
    ):
        self._set_u32(self.optional_header + 0x08, value)

    def get_size_of_uninitialized_data(self) -> int:
        return self._u32(self.optional_header + 0x0C)

    def set_size_of_uninitialized_data(
        self,
        value: int,
    ):
        self._set_u32(self.optional_header + 0x0C, value)

    def recalculate_content_sizes(
        self,
        added: list[Section],
    ):
        """
        Add the raw size of each new section to SizeOfCode /
        SizeOfInitializedData / SizeOfUninitializedData according to
        its content flags.
        """

        for section in added:

            if section.characteristics & IMAGE_SCN_CNT_CODE:

                self.set_size_of_code(
                    self.get_size_of_code() + section.raw_size
                )

            if (
                section.characteristics
                & IMAGE_SCN_CNT_INITIALIZED_DATA
            ):

                self.set_size_of_initialized_data(
                    self.get_size_of_initialized_data()
                    + section.raw_size
                )

            if (
                section.characteristics
                & IMAGE_SCN_CNT_UNINITIALIZED_DATA
            ):

                self.set_size_of_uninitialized_data(
                    self.get_size_of_uninitialized_data()
                    + section.raw_size
                )

    def set_checksum(
        self,
        value: int,
    ):
        self._set_u32(self.optional_header + 0x40, value)

    #
    # Data directories
    #

    @property
    def image_base(self) -> int:

        if self.is_pe32_plus:
            return struct.unpack_from(
                "<Q", self.image, self.optional_header + 24
            )[0]

        return self._u32(self.optional_header + 28)

    def get_data_directory(
        self,
        index: int,
    ) -> tuple[int, int]:

        offset = self.data_directory_offset + index * 8

        return (
            self._u32(offset),
            self._u32(offset + 4),
        )

    def set_data_directory(
        self,
        index: int,
        virtual_address: int,
        size: int,
    ):

        offset = self.data_directory_offset + index * 8

        self._set_u32(offset, virtual_address)

        self._set_u32(offset + 4, size)

    def set_data_directory_size(
        self,
        index: int,
        size: int,
    ):

        self._set_u32(
            self.data_directory_offset + index * 8 + 4,
            size,
        )

    #
    # Overlay
    #

    def strip_overlay(self) -> int:
        """
        Remove everything after the last section. Returns the number
        of bytes removed.
        """

        end = self.raw_end()

        removed = len(self.image) - end

        if removed > 0:
            del self.image[end:]

        return max(removed, 0)

    def clear_security_directory(self):
        """
        The certificate table lives in the overlay; without it the
        directory must be empty.
        """

        self.set_data_directory(DIRECTORY_SECURITY, 0, 0)

    def set_certificate_table(
        self,
        contents: bytes,
    ):
        """
        Append an Authenticode certificate table as the overlay and
        point the security directory at it.
        """

        self.strip_overlay()

        offset = len(self.image)

        self.image.extend(contents)

        self.set_data_directory(
            DIRECTORY_SECURITY,
            offset,
            len(contents),
        )

    #
    # Checksum
    #

    def compute_pe_checksum(
        self,
    ):

        checksum_offset = self.optional_header + 0x40

        #
        # Checksum field must be zero while
        # computing the checksum.
        #

        self._set_u32(checksum_offset, 0)

        length = len(self.image)

        data = bytes(self.image)

        if length & 1:
            data += b"\0"

        checksum = sum(
            struct.unpack_from(f"<{len(data) // 2}H", data)
        )

        while checksum >> 16:

            checksum = (
                (checksum & 0xFFFF)
                + (checksum >> 16)
            )

        checksum = (checksum + length) & 0xFFFFFFFF

        self._set_u32(checksum_offset, checksum)

        return checksum

    def save(
        self,
        output_path,
    ):

        with open(output_path, "wb") as f:
            f.write(self.image)
