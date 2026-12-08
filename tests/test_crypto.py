import pytest
from cryptography.exceptions import InvalidTag
from keystone.crypto import NONCE_SIZE, encrypt, decrypt
from keystone.kdf import derive_key, generate_salt

def test_blob_length():
    key = derive_key("password", generate_salt())
    plaintext = b"Secret message"
    encrypted_data = encrypt(key, plaintext)
    assert len(encrypted_data) == NONCE_SIZE + len(plaintext) + 16  # The length of the encrypted blob should be 56 bytes (12 bytes nonce + 44 bytes ciphertext for a 32-byte plaintext with AES-GCM overhead).

def test_encrypt_decrypt():
    key = derive_key("password", generate_salt())
    plaintext = b"Secret message"
    assert decrypt(key, encrypt(key, plaintext)) == plaintext  # Decrypted data should match the original plaintext

def test_encryption_same_data_twice():
    key = derive_key("password", generate_salt())
    plaintext = b"Secret message"
    assert encrypt(key, plaintext) != encrypt(key, plaintext)  # Encrypting the same data twice should produce different ciphertexts due to the random nonce.

def test_decrypt_with_wrong_key():
    with pytest.raises(InvalidTag):
        key1 = derive_key("password1", generate_salt())
        key2 = derive_key("password2", generate_salt())
        plaintext = b"Secret message"
        encrypted_data = encrypt(key1, plaintext)
        
        decrypt(key2, encrypted_data)# Decryption should fail with the wrong key
        # An exception should be raised when trying to decrypt with the wrong key

def test_tampering_fail():
    with pytest.raises(InvalidTag):
        key = derive_key("password", generate_salt())
        plaintext = b"Secret message"
        encrypted_data = encrypt(key, plaintext)
        ecrypted_data = bytearray(encrypted_data)
        ecrypted_data[-1] ^= 0x01  # Tamper with the last byte of the encrypted data
        
        decrypt(key, bytes(ecrypted_data))# Decryption should fail due to tampering
        # An exception should be raised when trying to decrypt tampered data