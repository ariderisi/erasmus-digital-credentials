import os
import json
from base64 import b64encode, b64decode
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding

def cifra_wallet(data: dict, key: bytes) -> dict:
    """
    Cifra i dati da salvare nel wallet usando AES-256-CBC.

    :param data: dizionario da cifrare
    :param key: chiave AES da 32 byte
    :return: dict con iv e ciphertext entrambi codificati in base64
    """
    json_data = json.dumps(data).encode()
    padder = sym_padding.PKCS7(128).padder()
    padded_data = padder.update(json_data) + padder.finalize()

    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    return {
        "iv": b64encode(iv).decode(),
        "ciphertext": b64encode(ciphertext).decode()
    }

def decifra_wallet(enc_package: dict, key: bytes) -> dict:
    """
    Decifra i dati del wallet cifrati in AES-256-CBC.

    :param enc_package: dict con 'iv' e 'ciphertext' (entrambi base64)
    :param key: chiave AES da 32 byte
    :return: dizionario decifrato
    """
    iv = b64decode(enc_package["iv"])
    ciphertext = b64decode(enc_package["ciphertext"])

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    return json.loads(plaintext.decode())