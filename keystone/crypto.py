import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from keystone.kdf import derive_key, generate_salt

NONCE_SIZE = 12  #aesgcm standard nonce size

def encrypt(key: bytes, plaintext: bytes, associated_data: bytes = None) -> bytes:
    """Encrypt the given plaintext using AES-GCM with the provided key and associated data."""
    
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(NONCE_SIZE)  #create 12 byte nonce
    
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    
    return nonce + ciphertext  #add the nonce to ciphertext for decryption

def decrypt(key: bytes, blob:bytes, associated_data: bytes = None) -> bytes:
    """Decrypt the given blob using AES-GCM with the provided key and associated data."""
    
    aesgcm = AESGCM(key)
    nonce = blob[:NONCE_SIZE]  #cut off the nonce from the blob
    ciphertext = blob[NONCE_SIZE:]  #cut off the ciphertext from the blob
    
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)
    
    return plaintext
