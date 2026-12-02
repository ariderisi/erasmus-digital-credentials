import os
import json
import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding

from entities.digital_entity import DigitalEntity
from functionalities.verifiy_presentation import verifica_presentazione
from structures.credential import Credential
from structures.merkle_tree import MerkleTree
from functionalities.crypto_utils import (
    cifra_con_aes,
    cifra_chiave_asimmetrica,
    firma_con_ecdsa,
    decifra_chiave_asimmetrica,
    decifra_con_aes
)
from functionalities.wallet_crypto import cifra_wallet, decifra_wallet


class Student(DigitalEntity):
    def __init__(self, validator, nome, cognome, nazione_nascita, data_nascita, sesso,
                 città_nascita, cod_fiscale, certificato_ea, universita_ospitante=None,
                 universita_origine=None, credenziale=None):
        super().__init__()
        self.genera_coppia_chiavi()
        self.private_key_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key_rsa = self.private_key_rsa.public_key()

        self.validator = validator
        self.validator._validate_date(data_nascita, "data_nascita")
        self.validator._validate_string(cod_fiscale, "cod_fiscale")
        self.validator._validate_only_char(nome, "nome")
        self.validator._validate_only_char(cognome, "cognome")
        self.validator._validate_sesso(sesso, "sesso")
        self.validator._validate_only_char(nazione_nascita, "nazione_nascita")
        self.validator._validate_only_char(città_nascita, "città_nascita")

        self.nome = nome
        self.cognome = cognome
        self.nazione_nascita = nazione_nascita
        self.data_nascita = data_nascita
        self.sesso = sesso
        self.città_nascita = città_nascita
        self.cod_fiscale = cod_fiscale

        self.certificato_ea = certificato_ea
        self.universita_ospitante = universita_ospitante
        self.universita_origine = universita_origine
        self.credenziale = credenziale
        self.merkleroot = None
        self.wallet = []
        self.aes_key_wallet = os.urandom(32) 

    def dati_anagrafici(self):
        return {
            "nome": self.nome,
            "cognome": self.cognome,
            "nazione_nascita": self.nazione_nascita,
            "data_nascita": self.data_nascita,
            "sesso": self.sesso,
            "città_nascita": self.città_nascita,
            "codice_fiscale": self.cod_fiscale
        }

    def richiedi_credenziale(self):
        print(f"\n[STUDENTE] {self.nome} {self.cognome} → Richiede la credenziale a {self.universita_ospitante.id_universita}")
        self.universita_ospitante.processa_richiesta_emissione(self)

    def ricevi_pacchetto(self, pacchetto: dict, cert_univ):
        try:
            pubkey = self.certificato_ea.public_key()
            pubkey.verify(
                cert_univ.signature,
                cert_univ.tbs_certificate_bytes,
                padding.PKCS1v15() if isinstance(pubkey, rsa.RSAPublicKey) else ec.ECDSA(cert_univ.signature_hash_algorithm),
                cert_univ.signature_hash_algorithm if isinstance(pubkey, rsa.RSAPublicKey) else None
            )
            print("[✓] Certificato dell’università emittente verificato.")

            root_bytes = bytes.fromhex(pacchetto["merkleroot"])
            firma = bytes.fromhex(pacchetto["firma_universita"])
            cert_univ.public_key().verify(
                firma,
                root_bytes,
                ec.ECDSA(hashes.SHA256())
            )
            print("[✓] Firma della Merkle Root verificata.")

            aes_key = decifra_chiave_asimmetrica(bytes.fromhex(pacchetto["chiave_aes_cifrata"]), self.private_key_rsa)
            decrypted = decifra_con_aes(pacchetto["dati_cifrati"], aes_key)

            encrypted_local = cifra_wallet(decrypted, self.aes_key_wallet)

            self.credenziale = encrypted_local
            self.merkleroot = pacchetto["merkleroot"]
            self.wallet.append({
                "data": encrypted_local,
                "merkleroot": self.merkleroot,
                "firma": pacchetto["firma_universita"],
                "certificato_id": pacchetto["id_certificato"]
            })
            print("[✓] Credenziale cifrata e salvata nel wallet dello studente.")

        except Exception as e:
            print(f"[✗] Errore nel ricevere la credenziale: {e}")

    def genera_pacchetto_selettivo(self, foglie_selezionate: list[dict], usa_root_salvata=True):
        """
        Genera una presentazione selettiva includendo solo le foglie esattamente specificate.

        :param foglie_selezionate: lista di dizionari esatti da includere come foglie (es. [{"nome_corso": "Sicurezza"}])
        :param usa_root_salvata: se True, usa la root salvata nel wallet, altrimenti la ricalcola
        :return: pacchetto di presentazione selettiva
        """
        if not self.credenziale:
            raise ValueError("Credenziale non disponibile.")

        foglie = decifra_wallet(self.credenziale, self.aes_key_wallet)
        merkle = MerkleTree(foglie)

        proofs = []
        for richiesta in foglie_selezionate:
            trovato = False
            for idx, foglia in enumerate(foglie):
                if foglia == richiesta:
                    proof_path = merkle.get_proof(idx)
                    hashed_leaf = merkle.hashed_leaves[idx]
                    proofs.append({
                        "foglia": foglia,
                        "hash_foglia": hashed_leaf,
                        "path": proof_path,
                        "index": idx
                    })
                    trovato = True
                    break
            if not trovato:
                raise ValueError(f"Foglia {richiesta} non trovata nella credenziale.")

        root = self.merkleroot if usa_root_salvata else merkle.get_root()
        pacchetto = {
            "dati": proofs,
            "merkleroot": root,
            "firma_root_universita": self.wallet[-1]["firma"],
            "id_cred": next(f["ID_credenziale"] for f in foglie if "ID_credenziale" in f),
            "id_certificato": self.wallet[-1]["certificato_id"]
        }
        digest = hashlib.sha256(json.dumps(pacchetto, sort_keys=True).encode()).digest()
        pacchetto["firma_studente"] = firma_con_ecdsa(digest, self.private_key)
        return pacchetto


    def visualizza_wallet(self):
        for idx, voce in enumerate(self.wallet):
            decrypted_data = decifra_wallet(voce["data"], self.aes_key_wallet)
            id_cred = next((f["ID_credenziale"] for f in decrypted_data if "ID_credenziale" in f), "(ID non trovato)")
            print(f"• Credenziale {idx+1} → ID: {id_cred} | Root: {voce['merkleroot'][:12]}...")