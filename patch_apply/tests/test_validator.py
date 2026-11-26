import unittest

from operations import (
    DataPatchOperation,
)

from patchmodel import (
    Candidate,
    DataPatch,
    ResolutionStatus,
)

from validator import (
    PatchValidator,
    combine_confidence,
)


class ConfidenceTests(unittest.TestCase):

    def test_combination(self):

        self.assertEqual(combine_confidence([]), 0.0)

        self.assertEqual(combine_confidence([0.9]), 0.9)

        # 1 - 0.5 * 0.5
        self.assertEqual(combine_confidence([0.5, 0.5]), 0.75)

        # Never exceeds 1, never goes negative
        self.assertEqual(combine_confidence([1.0, 0.3]), 1.0)

        self.assertEqual(combine_confidence([-1.0]), 0.0)


class SelectionTests(unittest.TestCase):

    def setUp(self):
        self.validator = PatchValidator(
            min_confidence=0.6,
            ambiguity_margin=0.15,
        )

    def test_nothing(self):

        status, best = self.validator.select([])

        self.assertIs(status, ResolutionStatus.NOT_FOUND)

        self.assertIsNone(best)

    def test_clear_winner(self):

        status, best = self.validator.select([
            Candidate(rva=0x2000, confidence=0.5),
            Candidate(rva=0x1000, confidence=0.95),
        ])

        self.assertIs(status, ResolutionStatus.RESOLVED)

        self.assertEqual(best.rva, 0x1000)

    def test_low_confidence_is_rejected(self):

        status, _best = self.validator.select([
            Candidate(rva=0x1000, confidence=0.55),
        ])

        self.assertIs(status, ResolutionStatus.LOW_CONFIDENCE)

    def test_close_runner_up_is_ambiguous(self):

        status, _best = self.validator.select([
            Candidate(rva=0x1000, confidence=0.90),
            Candidate(rva=0x2000, confidence=0.80),
        ])

        self.assertIs(status, ResolutionStatus.AMBIGUOUS)


class ByteStateTests(unittest.TestCase):

    def operation(self):

        return DataPatchOperation(
            DataPatch(
                file_offset=2,
                original=b"\x57",
                patched=b"\x56",
            )
        )

    def test_counts(self):

        validator = PatchValidator()

        op = self.operation()

        analysis = validator.analyze(bytearray(b"\0\0\x57\0"), [op])

        self.assertTrue(analysis.ready_to_patch)

        analysis = validator.analyze(bytearray(b"\0\0\x56\0"), [op])

        self.assertTrue(analysis.already_patched)

        analysis = validator.analyze(bytearray(b"\0\0\x99\0"), [op])

        self.assertTrue(analysis.has_unknown)

        self.assertFalse(analysis.ready_to_patch)


if __name__ == "__main__":
    unittest.main()
