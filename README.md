# KeyStone

A command-line password manager I'm building to learn cybersecurity fundamentals, starting with
the basics and moving on to more advanced tools and libraries.

> ⚠️ Be warned, this is a learning project. **DO NOT USE FOR REAL PASSWORDS**

## How it works
- One **master password** unlocks everything. It is never stored: **Argon2id** derives a 256-bit key from it.
- That key encrypts the vault with **AES-256-GCM**, which also detects if the file was tampered with.
- Only the encrypted vault file is saved to disk.

## Features
- Unlock all passwords with one master password
- Generate secure random passwords and save them to the vault
- (Planned) Sync the encrypted vault to my laptop and phone

## Threat model
**Protects against:**
- Theft of the vault file or the laptop's disk
- Edits to the vault file (GCM detects tampering)

## Tech stack
Python · `cryptography` · `argon2-cffi`

## Progress
- [ ] Step 1: key derivation (Argon2id)
- [ ] Step 2: encrypt / decrypt (AES-256-GCM)
- [ ] Step 3: save / load the vault file
- [ ] Step 4: commands: init, add, get, list
- [ ] Step 5: password generator
- [ ] Step 6: sync across devices
