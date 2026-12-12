import pytest, json
from cryptography.exceptions import InvalidTag
from keystone.crypto import DecryptionError
from keystone.vault import init_vault, save_vault, load_vault


def test_vault_init_and_load(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)
    assert entries == {} #new vault has no entries

def test_vault_save_and_load(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)
    save_vault(vault_path, masterpass, header, {"key": "value"})
    header, entries = load_vault(vault_path, masterpass)
    assert entries == {"key": "value"} #saving and loading should preserve the entries

def test_vault_several_saves(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)  #load the vault to get the header
    save_vault(vault_path, masterpass, header, {"key1": "value1"})
    save_vault(vault_path, masterpass, header, {"key2": "value2"})
    assert load_vault(vault_path, masterpass)[1] == {"key2": "value2"}  #the last save should overwrite the previous one

def test_nonexistent_vault_load(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    with pytest.raises(FileNotFoundError):
        load_vault(vault_path, masterpass)  #loading a non-existent vault should raise FileNotFoundError`

def test_wrong_masterpass(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    with pytest.raises(InvalidTag):
        load_vault(vault_path, "wrongpassword")  #loading with the wrong master password should raise an exception
        
def test_tampered_vault(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)
    save_vault(vault_path, masterpass, header, {"key1": "value1"}) #add an entry to the vault
    #tamper with the vault file
    with open(vault_path) as f:
        data = f.read()
        vault_file = json.loads(data)
        vault_file["entries"] = ("B" if vault_file["entries"][0] == "A" else "A") + vault_file["entries"][1:]

        with open(vault_path, "w") as f:
            json.dump(vault_file, f)
    
    with pytest.raises(InvalidTag):
        load_vault(vault_path, masterpass)  #loading a tampered vault should raise an exception

def test_fresh_nonce_same_salt(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)
    save_vault(vault_path, masterpass, header, {"key1": "value1"})
    header1, entries1 = load_vault(vault_path, masterpass)
    
    # Save again with the same salt but different nonce
    save_vault(vault_path, masterpass, header, {"key2": "value2"})
    header2, entries2 = load_vault(vault_path, masterpass)
    
    assert entries1 != entries2  # The entries should be different due to different nonces

def test_init_existing_vault(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    with pytest.raises(FileExistsError):
        init_vault(vault_path, masterpass)  #initializing an existing vault should raise FileExistsError

def test_no_temp_file_leftover(tmp_path):
    vault_path = tmp_path / "test.vault"
    masterpass = "strongpassword"
    init_vault(vault_path, masterpass)
    header, entries = load_vault(vault_path, masterpass)
    save_vault(vault_path, masterpass, header, {"key1": "value1"})
    temp_path = vault_path.with_suffix('.vault.tmp')
    assert not temp_path.exists()  #there should be no leftover temporary file after saving