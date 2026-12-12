import json, os, base64
from keystone.crypto import encrypt, decrypt
from keystone.kdf import derive_key, generate_salt, TIME_COST, MEMORY_COST, PARALLELISM


def init_vault(path, masterpass):
    """
    Creates a new, empty, encrypted vault file at path.
    """
    
    if os.path.exists(path):
        raise FileExistsError(path)  #never overwrite an existing vault
    else:
        #generate and add the header to the vault file
        salt = generate_salt()
        header = {
            "version": 1,
            "kdf": {"salt": f"{base64.b64encode(salt).decode()}", 
                    "time_cost": TIME_COST, 
                    "memory_cost": MEMORY_COST, 
                    "parallelism": PARALLELISM},
        }
        
        save_vault(path, masterpass, header, {})  #save the vault with the initial empty entries


def save_vault(path, masterpass, header, entries):
    """
    Encrypts the entries and saves them, with the header, to the vault file.
    """
    
    with open(path, 'w') as f:
        key = derive_key(masterpass, 
                         base64.b64decode(header["kdf"]["salt"]), 
                         time_cost=header["kdf"]["time_cost"], 
                         memory_cost=header["kdf"]["memory_cost"], 
                         parallelism=header["kdf"]["parallelism"])
        encrypted_entries = entries.copy()
        
        #wrote out all the encoding steps to not get confused with data types
        data_to_bytes = json.dumps(encrypted_entries).encode() #srt -> bytes
        encrypted_entries = encrypt(key, data_to_bytes) #bytes -> encrypted bytes
        base64_ecoded_entries = base64.b64encode(encrypted_entries) #encrypted bytes -> base64 encoded bytes
        back_to_str = base64_ecoded_entries.decode() #base64 encoded bytes -> base64 encoded str
        
    #make a copy of the vault to atomically save it in case of a crash during the save process
    temp_path = str(path) + ".tmp"
    with open(temp_path, 'w') as f:
        json.dump({"header": header, "entries": back_to_str}, f)
        
        #atomically replace the vault file with the copy
    os.replace(temp_path, path)  


def load_vault(path, masterpass):   
    """
    Loads and decrypts the vault file. Returns (header, entries).
    """
    
    if not os.path.exists(path):
        raise FileNotFoundError(path)  #vault file must exist to load it
    with open(path, 'r') as f:
        encrypted_data = json.load(f)
        
    header = encrypted_data["header"]
    key = derive_key(masterpass, 
                        salt=base64.b64decode(header["kdf"]["salt"]), 
                        time_cost=header["kdf"]["time_cost"], 
                        memory_cost=header["kdf"]["memory_cost"], 
                        parallelism=header["kdf"]["parallelism"])
        
    #reverse steps in save_vault to get back the unencrypted decoded entries
    encrypted_data["entries"] = decrypt(key, base64.b64decode(encrypted_data["entries"])).decode()
    entries = json.loads(encrypted_data["entries"])  #convert the str back to a dict
            
    return header, entries  #return the header and a copy of the vault data to avoid accidental modifications
