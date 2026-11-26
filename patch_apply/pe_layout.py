# pe_layout.py

from exceptions import (
    SectionInjectionError,
)


def validate_layout(
    binary,
    expected_sections,
):

    failures = []

    actual_sections = {
        section.name: section
        for section in binary.sections
    }

    for expected in expected_sections:

        actual = actual_sections.get(
            expected.name
        )

        if actual is None:

            failures.append(
                f"Missing section: {expected.name}"
            )

            continue

        if expected.virtual_address is not None:

            if (
                actual.virtual_address
                != expected.virtual_address
            ):

                failures.append(
                    f"{expected.name} RVA: "
                    f"expected=0x{expected.virtual_address:x} "
                    f"actual=0x{actual.virtual_address:x}"
                )

        if expected.raw_offset is not None:

            if (
                actual.pointerto_raw_data
                != expected.raw_offset
            ):

                failures.append(
                    f"{expected.name} RAW: "
                    f"expected=0x{expected.raw_offset:x} "
                    f"actual=0x{actual.pointerto_raw_data:x}"
                )

    if failures:

        raise SectionInjectionError(
            "\n".join(failures)
        )

    return True