# overlaypatch.py

from __future__ import annotations

import struct

from exceptions import (
    PatchApplyError,
)


class OverlayReplacer:

    def __init__(
        self,
        image: bytearray,
    ):
        self.image = image

    def find_overlay_start(self):

        pe_offset = struct.unpack_from(
            "<I",
            self.image,
            0x3C,
        )[0]

        file_header = pe_offset + 4

        section_count = struct.unpack_from(
            "<H",
            self.image,
            file_header + 2,
        )[0]

        opt_size = struct.unpack_from(
            "<H",
            self.image,
            file_header + 16,
        )[0]

        section_table = (
            file_header
            + 20
            + opt_size
        )

        max_end = 0

        for i in range(section_count):

            sec = section_table + (
                i * 40
            )

            raw_size = struct.unpack_from(
                "<I",
                self.image,
                sec + 16,
            )[0]

            raw_ptr = struct.unpack_from(
                "<I",
                self.image,
                sec + 20,
            )[0]

            max_end = max(
                max_end,
                raw_ptr + raw_size,
            )

        return max_end

    def replace_overlay(
        self,
        overlay_bytes: bytes,
    ):

        #
        # Locate IMAGE_DIRECTORY_ENTRY_SECURITY
        #
        # OptionalHeader.DataDirectory[4]
        #

        pe_offset = struct.unpack_from(
            "<I",
            self.image,
            0x3C,
        )[0]

        optional_header = (
            pe_offset
            + 4
            + 20
        )

        #
        # PE32+
        #
        security_dir = (
            optional_header
            + 0x70
            + (4 * 8)
        )

        cert_offset = struct.unpack_from(
            "<I",
            self.image,
            security_dir,
        )[0]

        cert_size = struct.unpack_from(
            "<I",
            self.image,
            security_dir + 4,
        )[0]

        if cert_offset == 0:
            raise PatchApplyError(
                "Certificate table "
                "not present"
            )

        overlay_start = (
            self.find_overlay_start()
        )
        overlay_end = len(self.image)

        #
        # Remove existing overlay
        #

        del self.image[
            overlay_start:
            overlay_end
        ]

        #
        # Insert replacement overlay
        #

        self.image[
            overlay_start:
            overlay_start
        ] = overlay_bytes

        struct.pack_into(
            "<I",
            self.image,
            security_dir,
            overlay_start,
        )

        #
        # Update certificate size
        #

        struct.pack_into(
            "<I",
            self.image,
            security_dir + 4,
            len(overlay_bytes),
        )

        print(
            "overlay_start",
            overlay_start
        )

        print(
            "cert_offset",
            cert_offset
        )

        print(
            "cert_size",
            cert_size
        )

        print(
            "overlay_end",
            overlay_end
        )

        print(
            "file_size",
            len(self.image)
        )