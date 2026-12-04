# SPDX-License-Identifier: GPL-2.0-or-later
import os
import subprocess

import frrtest


def test_route_change_source_statistics():
    program = os.path.join(os.path.dirname(__file__), "test_route_changes")
    executable = frrtest.binpath(program)
    subprocess.run([executable], check=True)
