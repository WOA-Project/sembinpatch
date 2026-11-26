# The applier's modules import each other by plain name, so the
# patch_apply directory has to be on the path.
#
# Run from patch_apply:
#
#     python -m unittest discover -s tests -t .

import os
import sys

PROJECT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

if PROJECT not in sys.path:
    sys.path.insert(0, PROJECT)
