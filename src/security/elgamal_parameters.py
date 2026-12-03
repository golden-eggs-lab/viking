





import fcntl
from functools import lru_cache
from pathlib import Path

import gmpy2


MODP3072_P = gmpy2.mpz("""
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64
ECFB8504 58DBEF0A 8AEA7157 5D060C7D B3970F85 A6E1E4C7
ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B
F12FFA06 D98A0864 D8760273 3EC86A64 521F2B18 177B200C
BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31
43DB5BFC E0FD108E 4B82D120 A93AD2CA FFFFFFFF FFFFFFFF
""".replace(" ", "").replace("\n", ""), 16)
PARAMETER_SET = "rfc3526-group15-v1"
SECURITY_BITS = 128


@lru_cache(maxsize=1)
def _validate_modulus():
    q = (MODP3072_P - 1) // 2
    if not gmpy2.is_prime(MODP3072_P, 64) or not gmpy2.is_prime(q, 64):
        raise ValueError("Invalid built-in RFC 3526 Group 15 modulus")


def validate_parameters(p, q, g):
    if p != MODP3072_P or q != (p - 1) // 2:
        raise ValueError("128-bit-target profile requires RFC 3526 Group 15 p and q")
    _validate_modulus()
    if g != 2 or gmpy2.powmod(g, q, p) != 1:
        raise ValueError("RFC 3526 Group 15 requires the subgroup generator g=2")


def load_parameters(cache_dir=None):
    if cache_dir is None:
        cache_dir = Path(__file__).resolve().parents[1] / "tmp_security_parameters" / "elgamal_group15_128"
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    paths = [cache_dir / f"{name}.raw" for name in ("p", "q", "g")]

    with (cache_dir / ".parameters.lock").open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        present = [path.is_file() for path in paths]
        if any(present) and not all(present):
            raise ValueError(f"Incomplete ElGamal parameter cache: {cache_dir}")
        if all(present):
            try:
                p, q, g = [gmpy2.from_binary(path.read_bytes()) for path in paths]
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Malformed ElGamal parameter cache: {cache_dir}") from exc
        else:
            p = MODP3072_P
            q = (p - 1) // 2
            g = gmpy2.mpz(2)
            validate_parameters(p, q, g)
            for path, value in zip(paths, (p, q, g)):
                path.write_bytes(gmpy2.to_binary(value))
        validate_parameters(p, q, g)
        return p, q, g
