import unittest

import arm64


class RetargetTests(unittest.TestCase):

    def roundtrip(self, w, pc, target):

        moved = arm64.retarget(w, pc, target)

        self.assertEqual(arm64.branch_target(moved, pc), target)

        return moved

    def test_bl_keeps_opcode(self):

        # bl #0x240770 at 0x4df84, from the driver patch
        w = arm64.word(bytes.fromhex("fbc90794"))

        self.assertEqual(arm64.branch_target(w, 0x4DF84), 0x240770)

        moved = self.roundtrip(w, 0x4DF84, 0x400770)

        self.assertEqual(moved & 0xFC000000, w & 0xFC000000)

    def test_backward_branch(self):

        # b
        self.roundtrip(0x14000000, 0x240640, 0xF4A88)

    def test_conditional_and_compare_branches(self):

        # b.ne, cbz w9, tbnz w0 #31
        for w in (0x54000001, 0x34000009, 0x37F80000):

            moved = self.roundtrip(w, 0x1000, 0x1040)

            # Register, condition and tested bit are untouched
            self.assertEqual(moved & 0x1F, w & 0x1F)

    def test_adr_and_adrp(self):

        # adr x9
        self.roundtrip(0x10000009, 0x24000C, 0x242588)

        # adrp x8: the target is a page
        w = arm64.retarget(0x90000008, 0x2400F0, 0x242588)

        self.assertEqual(arm64.branch_target(w, 0x2400F0), 0x242000)

    def test_out_of_range(self):

        with self.assertRaises(arm64.RelocationRangeError):
            arm64.retarget(0x94000000, 0x1000, 0x1000 + (1 << 28))

        with self.assertRaises(arm64.RelocationRangeError):
            arm64.retarget(0x10000009, 0x1000, 0x1000 + (1 << 20))

        with self.assertRaises(arm64.RelocationRangeError):
            arm64.retarget(0x37F80000, 0x1000, 0x1000 + (1 << 15))

    def test_misaligned_branch(self):

        with self.assertRaises(arm64.RelocationRangeError):
            arm64.retarget(0x14000000, 0x1000, 0x1002)

    def test_not_pc_relative(self):

        # nop
        self.assertFalse(arm64.is_pc_relative(arm64.NOP))

        self.assertIsNone(arm64.branch_target(arm64.NOP, 0x1000))


class Low12Tests(unittest.TestCase):

    def test_add(self):

        # add x8, x8, #0xee8
        w = 0x913BA108

        self.assertEqual(arm64.low12(w), 0xEE8)

        self.assertEqual(arm64.low12(arm64.set_low12(w, 0x123)), 0x123)

    def test_load_store_is_scaled(self):

        # strb w31, [x2, #0x588]
        strb = arm64.word(bytes.fromhex("5f201639"))

        self.assertEqual(arm64.load_store_scale(strb), 1)

        self.assertEqual(arm64.low12(strb), 0x588)

        # ldr x8, [x11, #0xbc8]
        ldr = 0xF945E568

        self.assertEqual(arm64.load_store_scale(ldr), 8)

        self.assertEqual(arm64.low12(ldr), 0xBC8)

        self.assertEqual(arm64.low12(arm64.set_low12(ldr, 0x10)), 0x10)

        with self.assertRaises(arm64.RelocationRangeError):
            arm64.set_low12(ldr, 0x14)

    def test_adr_widened_to_adrp_add(self):

        # nop at 0x400008, adr x0 at 0x40000c, target far away
        adr = 0x10000000

        target = 0x188C04

        adrp, add = arm64.adr_to_adrp_add(adr, 0x40000C, target)

        self.assertTrue(arm64.is_adrp(adrp))

        self.assertTrue(arm64.is_add_immediate(add))

        self.assertEqual(
            arm64.branch_target(adrp, 0x400008) + arm64.low12(add),
            target,
        )

        # Both write and read x0
        self.assertEqual(adrp & 0x1F, 0)
        self.assertEqual(add & 0x3FF, 0)


if __name__ == "__main__":
    unittest.main()
