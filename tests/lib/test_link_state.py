import frrtest


class TestLinkState(frrtest.TestMultiOut):
    program = "./test_link_state"


for test in (
    "router scope",
    "equal IDs",
    "parallel links",
    "topology scope",
    "zero IDs",
    "missing identifiers",
    "stale reverse",
    "remote ID change",
    "address priority",
    "node only",
    "non IS-IS",
    "message import",
):
    TestLinkState.okfail(test + ":")
