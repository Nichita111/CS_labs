import hashlib
import random
import shutil
import subprocess
import unittest

from hashes import S_BOX, ripemd160, ripemd320, whirlpool

# ISO/IEC 10118-3 test vectors (the final version of Whirlpool).
WHIRLPOOL = {
    b"": "19FA61D75522A4669B44E39C1D2E1726C530232130D407F89AFEE0964997F7A7"
         "3E83BE698B288FEBCF88E3E03C4F0757EA8964E59B63D93708B138CC42A66EB3",
    b"a": "8ACA2602792AEC6F11A67206531FB7D7F0DFF59413145E6973C45001D0087B42"
          "D11BC645413AEFF63A42391A39145A591A92200D560195E53B478584FDAE231A",
    b"abc": "4E2448A4C6F486BB16B6562C73B4020BF3043E3A731BCE721AE1B303D97E6D4C"
            "7181EEBDB6C57E277D0E34957114CBD6C797FC9D95D8B582D225292076D4EEF5",
    b"message digest": "378C84A4126E2DC6E56DCC7458377AAC838D00032230F53CE1F5700C0FFB4D3B"
                       "8421557659EF55C106B4B52AC5A4AAA692ED920052838F3362E86DBD37A8903E",
}

# The RIPEMD-320 test vectors of its authors (Bosselaers' RIPEMD page).
RIPEMD320 = {
    b"": "22d65d5661536cdc75c1fdf5c6de7b41b9f27325ebc61e8557177d705a0ec880151c3a32a00899b8",
    b"a": "ce78850638f92658a5a585097579926dda667a5716562cfcf6fbe77f63542f99b04705d6970dff5d",
    b"abc": "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d",
    b"message digest": "3a8e28502ed45d422f68844f9dd316e7b98533fa3f2a91d29f84d425c88d6b4eff727df66a7c0197",
    b"abcdefghijklmnopqrstuvwxyz":
        "cabdb1810b92470a2093aa6bce05952c28348cf43ff60841975166bb40ed234004b8824463e6b009",
    b"1234567890" * 8:
        "557888af5f6d8ed62ab66945c6d2a0a47ecd5341e915eb8fea1d0524955f825dc717e4a008ab2d42",
}


def openssl_whirlpool(data):
    for candidate in ("/opt/homebrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl",
                      shutil.which("openssl")):
        if not candidate:
            continue
        result = subprocess.run([candidate, "dgst", "-whirlpool", "-provider", "legacy",
                                 "-provider", "default", "-binary"], input=data, capture_output=True)
        if result.returncode == 0 and len(result.stdout) == 64:
            return result.stdout
    return None


class TestWhirlpool(unittest.TestCase):
    def test_s_box(self):
        self.assertEqual(S_BOX[:8], [0x18, 0x23, 0xC6, 0xE8, 0x87, 0xB8, 0x01, 0x4F])
        self.assertEqual(sorted(S_BOX), list(range(256)))  # a permutation

    def test_iso_vectors(self):
        for data, expected in WHIRLPOOL.items():
            with self.subTest(data=data):
                self.assertEqual(whirlpool(data).hex().upper(), expected)

    def test_same_as_openssl(self):
        if openssl_whirlpool(b"abc") is None:
            self.skipTest("needs OpenSSL with the legacy provider")
        rng = random.Random(20)
        # lengths around the 32-byte length field and the 64-byte block
        for length in [0, 1, 31, 32, 33, 63, 64, 65, 127, 128, 500, 3940]:
            data = bytes(rng.getrandbits(8) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(whirlpool(data), openssl_whirlpool(data))


class TestRipemd(unittest.TestCase):
    def test_ripemd160_same_as_hashlib(self):
        rng = random.Random(160)
        for length in [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]:
            data = bytes(rng.getrandbits(8) for _ in range(length))
            with self.subTest(length=length):
                self.assertEqual(ripemd160(data), hashlib.new("ripemd160", data).digest())

    def test_ripemd320_vectors(self):
        for data, expected in RIPEMD320.items():
            with self.subTest(data=data[:20]):
                self.assertEqual(ripemd320(data).hex(), expected)

    def test_ripemd320_million_a(self):
        self.assertEqual(ripemd320(b"a" * 1_000_000).hex(),
                         "bdee37f4371e20646b8b0d862dda16292ae36f40965e8c8509e63d1dbddecc503e2b63eb9245bb66")

    def test_sizes(self):
        self.assertEqual(len(whirlpool(b"x")) * 8, 512)
        self.assertEqual(len(ripemd320(b"x")) * 8, 320)


if __name__ == "__main__":
    unittest.main()
