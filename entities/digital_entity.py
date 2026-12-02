from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives import serialization

class DigitalEntity:
    """
    Classe base per rappresentare un'entità digitale (es. studente, università, autorità).
    Fornisce funzionalità per la generazione e l'esportazione di chiavi pubbliche.
    """

    def __init__(self):
        """
        Inizializza l'entità senza chiavi.
        Le chiavi vanno generate esplicitamente tramite `genera_coppia_chiavi`.
        """
        self.private_key = None
        self.public_key = None

    def genera_coppia_chiavi(self, tipo="ECDSA", key_size=256):
        """
        Genera una coppia di chiavi asimmetriche, ECDSA o RSA.

        :param tipo: Tipo di chiave, può essere "ECDSA" (default) o "RSA"
        :param key_size: Dimensione chiave per RSA (2048 o 4096); ignorato per ECDSA
        :raises ValueError: se il tipo di chiave non è supportato
        """
        if tipo == "ECDSA":
            self.private_key = ec.generate_private_key(ec.SECP256R1())
        elif tipo == "RSA":
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=key_size
            )
        else:
            raise ValueError("Tipo di chiave non supportato. Usa 'ECDSA' o 'RSA'.")

        self.public_key = self.private_key.public_key()

    def esporta_chiave_pubblica(self):
        """
        Esporta la chiave pubblica nel formato PEM.

        :return: Chiave pubblica codificata in PEM (bytes)
        """
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
