import random
import secrets
import gmpy2
from security.helper import str2int, float2int
from security.key import EKey
from security.elgamal_parameters import load_parameters, PARAMETER_SET, SECURITY_BITS


class ElGamal:
    def __init__(self, key_length, group_length):
        if key_length < 256 or group_length != 3072:
            raise ValueError("128-bit-target ElGamal requires EG_KEY_LEN >= 256 and EG_BIT_LEN=3072")
        self.p, self.q, self.g = load_parameters()
        if self.q.bit_length() < key_length:
            raise ValueError("Requested subgroup size exceeds cached q size")
        self.security_bits = SECURITY_BITS
        self.parameter_set = PARAMETER_SET


        self.clen = len(gmpy2.to_binary(self.p))
        self.x          = None
        self.k          = None
        self.inverse    = None
        self.exp        = None
        self.mpk        = None
        self.reenc_key  = None

    def key_gen(self):
        self.x = self.gen_r()
        self.k = gmpy2.powmod(self.g, self.x, self.p)

        inverse         = gmpy2.sub(self.p, self.x)
        self.inverse    = gmpy2.sub(inverse, 1)
        self.exp        = gmpy2.add(self.x, 1)


        self._test()

    def get_ekey(self):
        ekey = EKey()
        ekey.fill(self.x, self.k)
        return ekey

    def compute_mpk(self, ekeys):
        mpk = gmpy2.mpz(1)
        for ekey in ekeys:
            mpk = gmpy2.mul(mpk, ekey.k)
            mpk = gmpy2.f_mod(mpk, self.p)
        self.mpk = mpk

    def _test(self):


        v       = random.randint(0, 100000)
        gr, m   = self.encrypt(v, self.k)


        re = self.decrypt(gr, m)

        assert v == re

    def gen_r(self):
        return gmpy2.mpz(secrets.randbelow(int(self.q) - 1) + 1)

    def encrypt(self, v, k, r=None):
        if r is None:
            r = self.gen_r()

        gr = gmpy2.powmod(self.g, r, self.p)

        grx = gmpy2.powmod(k, r, self.p)

        m = v * grx

        m = gmpy2.f_mod(m, self.p)

        return gr, m

    def decrypt(self, gr, m):
        re = gmpy2.powmod(gr, self.inverse, self.p)
        re = gmpy2.mul(re, m)
        re = gmpy2.f_mod(re, self.p)

        return re

    def encrypt_tid(self, inputs):

        tid = inputs[0]
        r = inputs[1]
        cipher = self.encrypt(tid, self.k, r)

        return (cipher[0], cipher[1], r)

    def encrypt_attr_eq(self, inputs):

        v = inputs[0]
        r = inputs[1]
        if isinstance(v, str):
            v = str2int(v)
        elif isinstance(v, float):
            v = float2int(v)

        return self.encrypt(v, self.mpk, r)

    def draw_reenckey(self):
        self.reenc_key = self.gen_r()

    def reecnrypted_tid(self, tid):
        c1, c2  = tid[0], tid[1]
        c1_xj   = gmpy2.powmod(c1, self.x, self.p)
        c2      = gmpy2.mul(c2, c1_xj)
        c2      = gmpy2.f_mod(c2, self.p)

        return (c1, c2)

    def reencrypt_attr_eq(self, inputs):
        v       = inputs[0]
        c1, c2  = v[0], v[1]
        c2      = self.decrypt(c1, c2)

        c1      = gmpy2.powmod(c1, self.reenc_key, self.p)
        c2      = gmpy2.powmod(c2, self.reenc_key, self.p)

        s       = inputs[1]
        gs      = gmpy2.powmod(self.g, s, self.p)
        c1      = gmpy2.mul(c1, gs)
        c1      = gmpy2.f_mod(c1, self.p)
        gsk     = gmpy2.powmod(self.mpk, s, self.p)
        c2      = gmpy2.mul(c2, gsk)
        c2      = gmpy2.f_mod(c2, self.p)

        return (c1, c2)

    def decrypt_attr_ord(self, inputs):
        c1, c2 = inputs[0], inputs[1]
        c2 = self.decrypt(c1, c2)
        return (c1, c2)

    def mul(self, grad_per_loc):

        gr = 1
        m = 1

        for grads in grad_per_loc:

            pgr = grads[0]
            pm = grads[1]

            gr = gmpy2.mul(gr, pgr)
            gr = gmpy2.f_mod(gr, self.p)

            m = gmpy2.mul(m, pm)
            m = gmpy2.f_mod(m, self.p)

        return (gr, m)

    def derand(self, inputs):

        grad = inputs[0]
        gr, m = grad[0], grad[1]
        r = inputs[1]

        m = self.decrypt(gr, m)

        gr_prime = gmpy2.powmod(self.g, r, self.p)
        gr = gmpy2.mul(gr, gr_prime)
        gr = gmpy2.f_mod(gr, self.p)

        grmpk = gmpy2.powmod(self.mpk, r, self.p)
        m = gmpy2.mul(m, grmpk)
        m = gmpy2.f_mod(m, self.p)

        return (gr, m)

    def encrypt_encoding(self, encoding):
        rs = encoding.rs
        pos = 0

        for zero in encoding.zeros:
            enc_zero = self.encrypt(zero, self.mpk, rs[pos])
            encoding.enc_zeros.append(enc_zero)
            pos += 1

        for one in encoding.ones:
            enc_one = self.encrypt(one, self.mpk, rs[pos])
            encoding.enc_ones.append(enc_one)
            pos += 1

        assert pos == len(rs)

        return encoding

    def reencrypt_encoding(self, encoding):
        new_zeros = []
        for ec in encoding.enc_zeros:
            r = self.gen_r()
            ec = self.reencrypt_attr_eq((ec, r))
            new_zeros.append(ec)
        new_ones = []
        for ec in encoding.enc_ones:
            r = self.gen_r()
            ec = self.reencrypt_attr_eq((ec, r))
            new_ones.append(ec)

        encoding.enc_zeros = new_zeros
        encoding.enc_ones = new_ones

