"""The Hermes Agent plugin's front door (plugin.yaml): Hermes loads this folder and calls register(ctx).

Not the Python package: that is python/riskrouter_recorder. SPDX-License-Identifier: Apache-2.0"""
import os
import sys


def register(ctx):
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "python")
    # The copy beside this file first, unless the package is already in use here.
    sys.path.insert(0, here)
    try:
        from riskrouter_recorder.hermes import register as plugin
    finally:
        sys.path.remove(here)
    return plugin(ctx)
