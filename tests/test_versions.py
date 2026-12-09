import unittest

from rollguard import versions as v


class Pep440(unittest.TestCase):
    def test_order(self):
        seq = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.1", "2.0"]
        for a, b in zip(seq, seq[1:]):
            self.assertEqual(v.compare("PyPI", a, b), -1, (a, b))

    def test_trailing_zeros_equal(self):
        self.assertEqual(v.compare("PyPI", "2.2", "2.2.0"), 0)

    def test_specifiers(self):
        self.assertTrue(v.pep440_satisfies("2.3.8", ">=2.2.2"))
        self.assertFalse(v.pep440_satisfies("3.0.0", ">=2.2.2,<3"))
        self.assertTrue(v.pep440_satisfies("2.31.0", "~=2.25"))
        self.assertFalse(v.pep440_satisfies("3.0", "~=2.25"))
        self.assertTrue(v.pep440_satisfies("1.4.2", "==1.4.*"))
        self.assertFalse(v.pep440_satisfies("1.5.0", "==1.4.*"))
        self.assertTrue(v.pep440_satisfies("1.0", ""))

    def test_prerelease(self):
        self.assertTrue(v.is_prerelease("PyPI", "3.0.0rc1"))
        self.assertFalse(v.is_prerelease("PyPI", "3.0.0"))


class SemVer(unittest.TestCase):
    def test_order_and_prerelease(self):
        self.assertEqual(v.compare("npm", "1.2.3-alpha", "1.2.3"), -1)
        self.assertEqual(v.compare("npm", "1.2.3-alpha.2", "1.2.3-alpha.10"), -1)
        self.assertEqual(v.compare("npm", "1.10.0", "1.9.9"), 1)
        self.assertEqual(v.compare("Go", "v1.2.3", "v1.2.4"), -1)

    def test_bump_kind(self):
        self.assertEqual(v.bump_kind("npm", "4.17.15", "4.17.21"), "patch")
        self.assertEqual(v.bump_kind("npm", "4.17.1", "4.20.0"), "minor")
        self.assertEqual(v.bump_kind("npm", "8.5.1", "9.0.0"), "major")
        self.assertEqual(v.bump_kind("npm", "0.18.0", "0.19.0"), "major")  # 0.x minor is breaking
        self.assertEqual(v.bump_kind("PyPI", "2.2.2", "2.3.8"), "minor")

    def test_npm_ranges(self):
        self.assertTrue(v.npm_satisfies("4.21.2", "^4.17.1"))
        self.assertFalse(v.npm_satisfies("5.0.0", "^4.17.1"))
        self.assertTrue(v.npm_satisfies("0.1.12", "~0.1.7"))
        self.assertFalse(v.npm_satisfies("0.2.0", "^0.1.7"))
        self.assertTrue(v.npm_satisfies("1.5.0", "1.x || >=2.5.0"))
        self.assertTrue(v.npm_satisfies("2.6.0", "1.x || >=2.5.0"))
        self.assertFalse(v.npm_satisfies("2.0.0", "1.x || >=2.5.0"))
        self.assertTrue(v.npm_satisfies("1.2.0", "1.0.0 - 1.3.0"))
        self.assertFalse(v.npm_satisfies("2.0.0-rc.1", "^1.0.0"))
        self.assertFalse(v.npm_satisfies("1.0.0", "file:../x"))


class OsPackages(unittest.TestCase):
    def test_dpkg(self):
        self.assertEqual(v.compare("Debian:12", "1.0~rc1-1", "1.0-1"), -1)
        self.assertEqual(v.compare("Debian:12", "2:1.0-1", "1:9.9-1"), 1)
        self.assertEqual(v.compare("Debian:12", "1.2.3-1", "1.2.3-10"), -1)
        self.assertEqual(v.compare("Debian:12", "1.2.3-1+deb12u1", "1.2.3-1"), 1)
        self.assertEqual(v.compare("Debian:12", "7.88.1-10+deb12u5", "7.88.1-10+deb12u5"), 0)

    def test_apk(self):
        self.assertEqual(v.compare("Alpine:v3.14", "1.33.1-r2", "1.33.1-r10"), -1)
        self.assertEqual(v.compare("Alpine:v3.14", "1.1.1k-r0", "1.1.1l-r0"), -1)
        self.assertEqual(v.compare("Alpine:v3.14", "1.2_rc1-r0", "1.2-r0"), -1)
        self.assertEqual(v.compare("Alpine:v3.14", "1.2_p1-r0", "1.2-r0"), 1)
        self.assertEqual(v.compare("Alpine:v3.14", "1.2.12-r3", "1.2.12-r3"), 0)

    def test_garbage_does_not_raise(self):
        self.assertIn(v.compare("PyPI", "not a version", "1.0"), (-1, 1))
        self.assertIn(v.compare("npm", "???", "1.0.0"), (-1, 1))


if __name__ == "__main__":
    unittest.main()
