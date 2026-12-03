from security.elgamal import ElGamal
import gmpy2
import hashlib
import time
import os
import logging
from time import sleep

log = logging.getLogger('fedtopk')








_env_bitlen = os.environ.get("FEDTOPK_COMP_BITLEN")
if _env_bitlen is not None:
    COMPARATOR_BIT_LEN = int(_env_bitlen)
    log.info(f'[CONFIG] COMPARATOR_BIT_LEN overridden to {COMPARATOR_BIT_LEN} via FEDTOPK_COMP_BITLEN')
else:
    COMPARATOR_BIT_LEN = 64






_env_id_bitlen = os.environ.get("FEDTOPK_ID_BITLEN")
if _env_id_bitlen is not None:
    ID_BIT_LEN = int(_env_id_bitlen)
    log.info(f'[CONFIG] ID_BIT_LEN overridden to {ID_BIT_LEN} via FEDTOPK_ID_BITLEN')
else:
    ID_BIT_LEN = 32

rand = gmpy2.random_state(hash(gmpy2.random_state()))


def derive_bit_length(max_score_value):




    if max_score_value <= 0:
        return 2
    return max(int(max_score_value).bit_length() + 1, 2)


def _hash_prefix(prefix_str: str, bit_len: int) -> gmpy2.mpz:

















    digest = hashlib.sha256(prefix_str.encode('ascii')).digest()
    raw = int.from_bytes(digest, 'big')

    mask = (1 << bit_len) - 1
    val = raw & mask
    if val < 2:
        val = 2
    return gmpy2.mpz(val)


class Encoding():
	def __init__(self):
		pass

	def _rand_filler(self, bit_len: int):







		max_val = gmpy2.mpz(1 << bit_len)

		return gmpy2.mpz_random(rand, max_val - 2) + 2

	def addLeadingZeros(self, binary_str, expected_byte_len):
		str_len = len(binary_str)
		if str_len < expected_byte_len:
			leadingZeros = '0' * (expected_byte_len - str_len)
			outputBinaryString = leadingZeros + binary_str
		elif str_len > expected_byte_len:
			raise ValueError(
				f"Value requires {str_len} bits but composite bit length is "
				f"{expected_byte_len}. Increase FEDTOPK_COMP_BITLEN or FEDTOPK_ID_BITLEN."
			)
		else:
			outputBinaryString = binary_str
		return outputBinaryString

	def calcZeroEncoding(self, number, byte_length):







		binaryNumber     = bin(number)[2:]
		fullBinaryNumber = self.Encoding.addLeadingZeros(binaryNumber, byte_length)
		binaryLength     = len(fullBinaryNumber)
		setZeroEncoding  = []
		for byteInd in range(binaryLength):
			ind_tmp  = binaryLength - byteInd - 1
			byte_tmp = fullBinaryNumber[ind_tmp]
			if byte_tmp == '0':

				prefix_str = fullBinaryNumber[:ind_tmp] + '1'
				setZeroEncoding.append(_hash_prefix(prefix_str, byte_length))
			else:
				setZeroEncoding.append(self.Encoding._rand_filler(byte_length))
		return setZeroEncoding

	def calcOneEncoding(self, number, byte_length):







		binaryNumber     = bin(number)[2:]
		fullBinaryNumber = self.Encoding.addLeadingZeros(binaryNumber, byte_length)
		binaryLength     = len(fullBinaryNumber)
		setOneEncoding   = []
		for byteInd in range(binaryLength):
			ind_tmp  = binaryLength - byteInd - 1
			byte_tmp = fullBinaryNumber[ind_tmp]
			if byte_tmp == '1':

				prefix_str = fullBinaryNumber[:ind_tmp + 1]
				setOneEncoding.append(_hash_prefix(prefix_str, byte_length))
			else:
				setOneEncoding.append(self.Encoding._rand_filler(byte_length))
		return setOneEncoding
