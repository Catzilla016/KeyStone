import secrets
from argon2.low_level import hash_secret_raw, Type 

TIME_COST = 3
MEMORY_COST = 65536
PARALLELISM = 4
KEY_LENGTH = 32

def generate_salt(length: int = 16) -> bytes:
    """Generate a random salt of the specified length."""
    
    return secrets.token_bytes(length)


def derive_key(password: str, salt: bytes, time_cost: int = TIME_COST, memory_cost: int = MEMORY_COST, parallelism: int = PARALLELISM, hash_len: int = KEY_LENGTH) -> bytes:
    """Derive a key from the given password and salt using Argon2."""

    key = hash_secret_raw(
        password.encode(), salt,
        time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism, hash_len=hash_len, type=Type.ID
    )

    return key

