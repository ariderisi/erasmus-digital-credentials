import json
import os
from base64 import b64encode, b64decode
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives import hashes, serialization, padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# === FIRMA DIGITALE CON ECDSA ===

def firma_con_ecdsa(digest: bytes, private_key) -> str:
    """
    Firma un messaggio (digest) usando la chiave privata ECDSA.

    :param digest: digest del messaggio (es. Merkle Root) in bytes
    :param private_key: chiave privata ECDSA
    :return: firma codificata in esadecimale
    """
    signature = private_key.sign(digest, ec.ECDSA(hashes.SHA256()))
    return signature.hex()

# === CIFRATURA AES-256 CBC ===

def cifra_con_aes(data: dict, key: bytes) -> dict:
    """
    Cifra un dizionario JSON usando AES-256 in modalità CBC con IV casuale.

    :param data: dizionario da cifrare
    :param key: chiave simmetrica AES da 32 byte (256 bit)
    :return: dizionario contenente 'iv' e 'ciphertext' entrambi base64
    """
    assert len(key) == 32, "La chiave AES deve essere lunga 256 bit (32 byte)."
    json_data = json.dumps(data).encode()

    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(json_data) + padder.finalize()

    iv = os.urandom(16)  # IV da 128 bit
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return {
        "iv": b64encode(iv).decode(),
        "ciphertext": b64encode(ciphertext).decode()
    }

def decifra_con_aes(enc_package: dict, key: bytes) -> dict:
    """
    Decifra un dizionario cifrato con AES-256 CBC.

    :param enc_package: dizionario con chiavi 'iv' e 'ciphertext' (entrambi base64)
    :param key: chiave simmetrica AES da 32 byte
    :return: dizionario JSON decifrato
    """
    iv = b64decode(enc_package["iv"])
    ciphertext = b64decode(enc_package["ciphertext"])

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    return json.loads(plaintext.decode())

# === CIFRATURA ASIMMETRICA PER LA CHIAVE AES ===

def cifra_chiave_asimmetrica(aes_key: bytes, pubkey):
    """
    Cifra una chiave AES simmetrica usando una chiave pubblica RSA.

    :param aes_key: chiave AES da cifrare (in bytes)
    :param pubkey: chiave pubblica RSA
    :return: chiave AES cifrata
    """
    return pubkey.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def decifra_chiave_asimmetrica(encrypted_key: bytes, privkey):
    """
    Decifra una chiave AES cifrata con RSA OAEP.

    :param encrypted_key: chiave AES cifrata (in bytes)
    :param privkey: chiave privata RSA corrispondente
    :return: chiave AES decifrata (in bytes)
    """
    return privkey.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
