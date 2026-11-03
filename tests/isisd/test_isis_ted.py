import frrtest


class TestIsisTed(frrtest.TestMultiOut):
    program = "./test_isis_ted"


TestIsisTed.exit_cleanly()
