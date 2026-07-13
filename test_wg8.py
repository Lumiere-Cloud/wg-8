"""WG-8 流密码实现的单元测试。"""

import unittest
from gf256 import gf256_add, gf256_mul, gf256_pow, gf256_trace
from wg_permutation import WGP8_LUT, WGT8_LUT, wgp8, wgt8, _compute_wgp8_lut
from lfsr import LFSR
from wg8_cipher import WG8Cipher


class TestGF256(unittest.TestCase):
    """GF(2^8) 算术测试。"""

    def test_add_identity(self):
        for x in [0x00, 0x01, 0xAB, 0xFF]:
            self.assertEqual(gf256_add(x, 0), x)

    def test_add_inverse(self):
        for x in [0x00, 0x01, 0xAB, 0xFF]:
            self.assertEqual(gf256_add(x, x), 0)

    def test_add_commutative(self):
        for a in [0x12, 0xAB, 0xFF]:
            for b in [0x34, 0xCD, 0x01]:
                self.assertEqual(gf256_add(a, b), gf256_add(b, a))

    def test_mul_identity(self):
        for x in [0x01, 0xAB, 0xFF]:
            self.assertEqual(gf256_mul(x, 1), x)

    def test_mul_zero(self):
        for x in [0x00, 0x01, 0xAB, 0xFF]:
            self.assertEqual(gf256_mul(x, 0), 0)

    def test_mul_commutative(self):
        for a in [0x12, 0xAB, 0xFF]:
            for b in [0x34, 0xCD, 0x01]:
                self.assertEqual(gf256_mul(a, b), gf256_mul(b, a))

    def test_mul_irr_poly(self):
        result = gf256_mul(0x02, 0x87)
        self.assertIsInstance(result, int)
        self.assertTrue(0 <= result <= 0xFF)

    def test_pow_zero(self):
        self.assertEqual(gf256_pow(0, 5), 0)
        self.assertEqual(gf256_pow(0, 1), 0)

    def test_pow_one(self):
        for x in [0x01, 0xAB, 0xFF]:
            self.assertEqual(gf256_pow(x, 0), 1)
            self.assertEqual(gf256_pow(x, 1), x)

    def test_pow_zero_exp_zero(self):
        self.assertEqual(gf256_pow(0, 0), 1)

    def test_pow_x19(self):
        for x in range(256):
            p = gf256_pow(x, 19)
            self.assertTrue(0 <= p <= 0xFF)

    def test_trace_range(self):
        for x in range(256):
            t = gf256_trace(x)
            self.assertIn(t, (0, 1))


class TestWGPermutation(unittest.TestCase):
    """WGP-8 和 WGT-8 测试。"""

    def test_lut_range(self):
        self.assertEqual(len(WGP8_LUT), 256)
        for v in WGP8_LUT:
            self.assertTrue(0 <= v <= 0xFF)

    def test_lut_is_permutation(self):
        unique = set(WGP8_LUT)
        self.assertEqual(len(unique), 256)

    def test_wgp8_zero(self):
        self.assertEqual(wgp8(0), 0)

    def test_wgp8_one(self):
        self.assertEqual(wgp8(1), 1)

    def test_wgp8_range(self):
        for x in range(256):
            self.assertTrue(0 <= wgp8(x) <= 0xFF)

    def test_wgt8_bits(self):
        for x in range(256):
            self.assertIn(wgt8(x), (0, 1))

    def test_lut_precompute_consistency(self):
        lut2 = _compute_wgp8_lut()
        self.assertEqual(WGP8_LUT, lut2)

    def test_wgt8_lut_consistency(self):
        from gf256 import gf256_trace
        expected = [gf256_trace(v) for v in WGP8_LUT]
        self.assertEqual(WGT8_LUT, expected)


class TestLFSR(unittest.TestCase):
    """LFSR 状态管理测试。"""

    def test_load_key_iv_length(self):
        lfsr = LFSR()
        with self.assertRaises(ValueError):
            lfsr.load_key_iv(b'123', b'4567890123')
        with self.assertRaises(ValueError):
            lfsr.load_key_iv(b'1234567890', b'45678901')

    def test_load_key_iv_correctness(self):
        lfsr = LFSR()
        key = bytes(range(10))
        iv = bytes(range(10, 20))
        lfsr.load_key_iv(key, iv)
        state = lfsr.get_state()
        self.assertEqual(len(state), 20)
        for i in range(10):
            expected_even = ((key[i] & 0x0F) << 4) | (iv[i] & 0x0F)
            expected_odd = (key[i] & 0xF0) | ((iv[i] >> 4) & 0x0F)
            self.assertEqual(state[2 * i], expected_even)
            self.assertEqual(state[2 * i + 1], expected_odd)

    def test_clock_init_changes_state(self):
        lfsr = LFSR()
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        lfsr.load_key_iv(key, iv)
        state_before = lfsr.get_state()
        lfsr.clock_init()
        state_after = lfsr.get_state()
        self.assertNotEqual(state_before, state_after)
        self.assertEqual(len(state_after), 20)

    def test_clock_run_changes_state(self):
        lfsr = LFSR()
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        lfsr.load_key_iv(key, iv)
        state_before = lfsr.get_state()
        lfsr.clock_run()
        state_after = lfsr.get_state()
        self.assertNotEqual(state_before, state_after)


class TestWG8Cipher(unittest.TestCase):
    """WG-8 密码测试。"""

    def test_key_iv_length(self):
        with self.assertRaises(ValueError):
            WG8Cipher(b'short', b'1234567890')
        with self.assertRaises(ValueError):
            WG8Cipher(b'1234567890', b'short')

    def test_encrypt_decrypt_roundtrip(self):
        key = bytes(range(10))
        iv = bytes(range(10, 20))
        plaintext = b'Hello, WG-8!'
        cipher = WG8Cipher(key, iv)
        ciphertext = cipher.encrypt(plaintext)
        cipher2 = WG8Cipher(key, iv)
        decrypted = cipher2.decrypt(ciphertext)
        self.assertEqual(plaintext, decrypted)

    def test_encrypt_different_key_different_output(self):
        key1 = bytes(range(10))
        key2 = bytes(x ^ 0xFF for x in range(10))
        iv = bytes(range(10, 20))
        plaintext = b'Test WG-8'
        c1 = WG8Cipher(key1, iv).encrypt(plaintext)
        c2 = WG8Cipher(key2, iv).encrypt(plaintext)
        self.assertNotEqual(c1, c2)

    def test_encrypt_different_iv_different_output(self):
        key = bytes(range(10))
        iv1 = bytes(range(10, 20))
        iv2 = bytes(range(20, 30))
        plaintext = b'Test WG-8'
        c1 = WG8Cipher(key, iv1).encrypt(plaintext)
        c2 = WG8Cipher(key, iv2).encrypt(plaintext)
        self.assertNotEqual(c1, c2)

    def test_encrypt_empty(self):
        key = bytes(10)
        iv = bytes(10)
        cipher = WG8Cipher(key, iv)
        self.assertEqual(cipher.encrypt(b''), b'')

    def test_keystream_length(self):
        key = bytes(10)
        iv = bytes(10)
        cipher = WG8Cipher(key, iv)
        ks = cipher.generate_keystream(64)
        self.assertEqual(len(ks), 8)

    def test_encrypt_twice_same(self):
        key = bytes(range(1, 11))
        iv = bytes(range(11, 21))
        pt = b'Test data'
        c1 = WG8Cipher(key, iv).encrypt(pt)
        c2 = WG8Cipher(key, iv).encrypt(pt)
        self.assertEqual(c1, c2)

    def test_decrypt_is_encrypt(self):
        key = bytes(range(1, 11))
        iv = bytes(range(11, 21))
        pt = b'Symmetric test'
        cipher = WG8Cipher(key, iv)
        ct = cipher.encrypt(pt)
        cipher2 = WG8Cipher(key, iv)
        self.assertEqual(cipher2.decrypt(ct), pt)

    def test_large_data(self):
        key = bytes(range(10))
        iv = bytes(range(10, 20))
        pt = b'A' * 10000
        cipher = WG8Cipher(key, iv)
        ct = cipher.encrypt(pt)
        cipher2 = WG8Cipher(key, iv)
        self.assertEqual(cipher2.decrypt(ct), pt)


class TestKnownVectors(unittest.TestCase):
    """WG-8 已知向量测试。"""

    def test_known_key_iv_zero(self):
        cipher = WG8Cipher(bytes(10), bytes(10))
        ks = cipher.generate_keystream(128)
        self.assertEqual(len(ks), 16)
        expected = bytes([0] * 16)
        self.assertEqual(ks, expected)

    def test_known_key_iv_alternating(self):
        key = bytes([0x12, 0x34, 0x56, 0x78, 0x9A,
                     0xBC, 0xDE, 0xF0, 0x11, 0x22])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76,
                    0x54, 0x32, 0x10, 0xAB, 0xCD])
        cipher = WG8Cipher(key, iv)
        ks = cipher.generate_keystream(128)
        self.assertEqual(len(ks), 16)
        expected = bytes([
            0xAF, 0x61, 0x59, 0x4B, 0xC3, 0x43, 0x0C, 0xA4,
            0x44, 0xCE, 0x31, 0xCA, 0xE3, 0xAC, 0xF6, 0x0B,
        ])
        self.assertEqual(ks, expected)

    def test_known_encrypt_decrypt(self):
        key = bytes([0x2B, 0xD6, 0x45, 0x9F, 0x82,
                     0xC4, 0x4A, 0xE0, 0x99, 0x71])
        iv = bytes([0x1A, 0x3C, 0x5E, 0x7F, 0x90,
                    0xB2, 0xD4, 0xF6, 0x08, 0x0A])
        pt = bytes(range(32))
        ct = WG8Cipher(key, iv).encrypt(pt)
        expected = bytes([
            0xB0, 0x11, 0x03, 0xC4, 0x0A, 0x2D, 0xCE, 0x71,
            0x2F, 0x77, 0x85, 0x2E, 0xE1, 0x38, 0x41, 0x17,
            0x74, 0x22, 0xE5, 0x79, 0x56, 0x23, 0xCE, 0xA3,
            0x60, 0x17, 0x4F, 0x79, 0x17, 0x5C, 0x9A, 0xCA,
        ])
        self.assertEqual(ct, expected)
        pt2 = WG8Cipher(key, iv).decrypt(ct)
        self.assertEqual(pt2, pt)


class TestEdgeCases(unittest.TestCase):
    """边界情况测试。"""

    def test_wgp8_permutation(self):
        lut = _compute_wgp8_lut()
        sorted_lut = sorted(lut)
        for i in range(256):
            self.assertEqual(sorted_lut[i], i)

    def test_multiple_cipher_instances(self):
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        ciphers = [WG8Cipher(key, iv) for _ in range(5)]
        keystreams = [c.generate_keystream(64) for c in ciphers]
        for ks in keystreams:
            self.assertEqual(ks, keystreams[0])

    def test_reset_cipher(self):
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        cipher = WG8Cipher(key, iv)
        ks1 = cipher.generate_keystream(64)
        cipher.reset(key, iv)
        ks2 = cipher.generate_keystream(64)
        self.assertEqual(ks1, ks2)


class TestStdWG8(unittest.TestCase):
    """std_wg8.py 单文件整合测试。"""

    def test_std_wg8_cipher_works(self):
        from std_wg8 import WG8Cipher as StdWG8Cipher
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv  = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        cipher = StdWG8Cipher(key, iv)
        pt = b"Hello, WG-8!"
        ct = cipher.encrypt(pt)
        cipher2 = StdWG8Cipher(key, iv)
        self.assertEqual(cipher2.decrypt(ct), pt)

    def test_std_wg8_known_vector(self):
        from std_wg8 import WG8Cipher as StdWG8Cipher
        key = bytes([0x12, 0x34, 0x56, 0x78, 0x9A,
                     0xBC, 0xDE, 0xF0, 0x11, 0x22])
        iv = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76,
                    0x54, 0x32, 0x10, 0xAB, 0xCD])
        cipher = StdWG8Cipher(key, iv)
        ks = cipher.generate_keystream(128)
        expected = bytes([
            0xAF, 0x61, 0x59, 0x4B, 0xC3, 0x43, 0x0C, 0xA4,
            0x44, 0xCE, 0x31, 0xCA, 0xE3, 0xAC, 0xF6, 0x0B,
        ])
        self.assertEqual(ks, expected)


class TestWG8Plugin(unittest.TestCase):
    """WG8Plugin 接口测试。"""

    def test_get_info(self):
        from std_wg8 import WG8Plugin
        plugin = WG8Plugin()
        info = plugin.get_info()
        self.assertEqual(info["name"], "WG-8")
        self.assertEqual(info["type"], "stream")
        self.assertEqual(info["key_size"], 80)
        self.assertEqual(info["iv_size"], 80)

    def test_encrypt_raises(self):
        from std_wg8 import WG8Plugin
        plugin = WG8Plugin()
        with self.assertRaises(NotImplementedError):
            plugin.encrypt(b"test", b"key")

    def test_generate_keystream(self):
        from std_wg8 import WG8Plugin
        plugin = WG8Plugin()
        key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
        iv  = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])
        ks = plugin.generate_keystream(key, iv, 8)
        self.assertEqual(len(ks), 8)
        from std_wg8 import WG8Cipher
        cipher = WG8Cipher(key, iv)
        expected = cipher.generate_keystream(64)
        self.assertEqual(ks, expected)


if __name__ == '__main__':
    unittest.main()
