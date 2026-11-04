import frrtest


class TestSrv6Usid(frrtest.TestMultiOut):
    program = "./test_srv6_usid"


TestSrv6Usid.onesimple("Simple test passed.")
