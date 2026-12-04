# SPDX-License-Identifier: GPL-2.0-or-later
import os
import subprocess

import frrtest


def test_bgp_route_change_observation():
    program = os.path.join(os.path.dirname(__file__), "test_bgp_route_changes")
    subprocess.run([frrtest.binpath(program)], check=True)
