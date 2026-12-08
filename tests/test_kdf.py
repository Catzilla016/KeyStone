import pytest
from cryptography.exceptions import InvalidTag
from keystone.kdf import derive_key, generate_salt
from keystone.crypto import NONCE_SIZE, encrypt, decrypt


def test_derive_key_length():
    key = derive_key("password", generate_salt())
    assert len(key) == 32 #check if the key is 32 bytes long
    
def test_generate_salt_length():
    salt = generate_salt()
    assert len(salt) == 16

def test_same_password_same_salt():
    salt = generate_salt()
    derived_key1 = derive_key("password", salt)
    derived_key2 = derive_key("password", salt)
    assert derived_key1 == derived_key2  # The same password and salt should produce the same key
    
def test_different_salts_same_password():
    salt1 = generate_salt()
    salt2 = generate_salt()
    derived_key1 = derive_key("password", salt1)
    derived_key2 = derive_key("password", salt2)
    assert derived_key1 != derived_key2  # Different salts should produce different keys

def test_different_passwords_same_salt():
    salt = generate_salt()
    derived_key1 = derive_key("password1", salt)
    derived_key2 = derive_key("password2", salt)
    assert derived_key1 != derived_key2  # Different passwords should produce different keys
    
def test_generate_salt_uniqueness():
    salt1 = generate_salt()
    salt2 = generate_salt()
    assert salt1 != salt2  # Different calls to generate_salt should produce different salts
    
