from entities.digital_entity import DigitalEntity
from functionalities.verifiy_presentation import verifica_presentazione
from structures.credential import Credential
from structures.merkle_tree import MerkleTree
from functionalities.crypto_utils import cifra_con_aes, cifra_chiave_asimmetrica, firma_con_ecdsa
from credentials.credentials_registry import carica_registro, pubblica_su_registro, revoca_credenziale
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
import os

class Universita(DigitalEntity):
    """
    Rappresenta un'università in grado di emettere credenziali accademiche.
    Gestisce il registro accademico, firma credenziali e ne pubblica la root.
    """

    def __init__(self, id_universita: str, nome_ufficiale: str, comune: str, validator=None):
        """
        Inizializza l'università con i dati identificativi e una coppia di chiavi digitali.

        :param id_universita: ID univoco dell'università (es. "Salerno")
        :param nome_ufficiale: nome completo ufficiale
        :param comune: città/comune sede dell’università
        :param validator: oggetto per la validazione dei dati (opzionale)
        """
        super().__init__()
        self.genera_coppia_chiavi()
        self.id_universita = id_universita
        self.nome_ufficiale = nome_ufficiale
        self.comune = comune
        self.certificato = None  # Certificato X.509 rilasciato dalla CA
        self.registro_accademico = None  # Registro contenente dati di studenti

    def set_registro_accademico(self, registro):
        """
        Imposta il registro accademico da cui prelevare dati per le credenziali.
        """
        self.registro_accademico = registro

    def crea_csr(self):
        """
        Crea una CSR (Certificate Signing Request) firmata dalla chiave privata dell’università.

        :return: oggetto x509.CertificateSigningRequest
        """
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, self.comune),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.nome_ufficiale),
            x509.NameAttribute(NameOID.COMMON_NAME, self.id_universita),
        ])
        return x509.CertificateSigningRequestBuilder().subject_name(subject).sign(self.private_key, hashes.SHA256())

    def processa_richiesta_emissione(self, studente):
        """
        Processa la richiesta dello studente e genera una credenziale accademica cifrata.

        :param studente: oggetto Student che richiede la credenziale
        """
        # Recupera i dati accademici dallo studente
        corso, esami, attivita = self.registro_accademico.get_dati_accademici(studente)

        # Costruisce la credenziale
        cred = Credential(
            studente.validator,
            studente.cod_fiscale,
            self.nome_ufficiale,
            studente.universita_origine.nome_ufficiale,
            corso,
            esami,
            attivita
        )

        # Costruisce l’albero di Merkle e calcola la root
        foglie = cred.to_leaf_list()
        merkle = MerkleTree(foglie)
        root_hex = merkle.get_root()

        # Firma la Merkle root
        firma = firma_con_ecdsa(bytes.fromhex(root_hex), self.private_key)
        cred.set_firma_digitale(firma)

        # Cifra i dati e prepara il pacchetto per lo studente
        aes_key = os.urandom(32)
        dati_cifrati = cifra_con_aes(foglie, aes_key)
        chiave_cifrata = cifra_chiave_asimmetrica(aes_key, studente.public_key_rsa)

        pacchetto = {
            "merkleroot": root_hex,
            "firma_universita": firma,
            "id_certificato": self.certificato.subject.rfc4514_string(),
            "dati_cifrati": dati_cifrati,
            "chiave_aes_cifrata": chiave_cifrata.hex()
        }

        # Invio pacchetto allo studente
        studente.ricevi_pacchetto(pacchetto, self.certificato)

        # Pubblicazione della root su registro pubblico
        pubblica_su_registro(
            merkleroot=root_hex,
            id_cred=cred.id_cred,
            did_universita=self.id_universita,
            stato="ATTIVA"
        )

    def ricevi_presentazione(self, pacchetto_selettivo, studente_pubkey, certificato_emittente):
        """
        Riceve e verifica un pacchetto di presentazione selettiva dallo studente.
        Controlla validità della firma dello studente, verifica Merkle proof e
        controlla lo stato della credenziale (revocata o attiva).
        """
        print(f"\n[UNIVERSITÀ] {self.id_universita} → Verifica la presentazione ricevuta...")

        # Carica il registro e verifica lo stato della credenziale
        from credentials.credentials_registry import carica_registro
        registro = carica_registro()

        id_cred = pacchetto_selettivo.get("id_cred")
        stato = None
        for entry in registro:
            if entry.get("ID_credenziale") == id_cred or entry.get("id_cred") == id_cred:
                stato = entry.get("stato", "ATTIVA")
                break

        if stato is None:
            print(f"[✗] Credenziale con ID {id_cred} non trovata nel registro pubblico.")
            return False
        elif stato == "REVOCATA":
            print(f"[✗] Credenziale {id_cred} risulta REVOCATA. Verifica fallita.")
            return False

        # Altrimenti, procede con la verifica della presentazione
        esito = verifica_presentazione(pacchetto_selettivo, studente_pubkey, certificato_emittente)
        if esito:
            print("[✓] Presentazione accettata.\n")
        else:
            print("[✗] Presentazione rifiutata.\n")
        return esito


    def revoca_cred(self, studente):
        """
        Richiede la revoca della credenziale attiva di uno studente, se presente nel registro.

        :param studente: oggetto Student di cui revocare la credenziale
        :return: True se la revoca è andata a buon fine, False altrimenti
        """
        if not studente.merkleroot:
            print(f"[!] Nessuna Merkle Root trovata per {studente.nome} {studente.cognome}.")
            return False

        registro = carica_registro()
        id_cred = next(
            (entry["id_cred"] for entry in registro
            if entry["merkleroot"] == studente.merkleroot and
                entry["did_universita"] == self.id_universita and
                entry["stato"] == "ATTIVA"),
            None
        )

        if id_cred:
            print(f"[UNIV {self.id_universita}] → Richiede la revoca della credenziale {id_cred}")
            return revoca_credenziale(id_cred, self.id_universita)
        else:
            print(f"[!] Nessuna credenziale attiva da revocare per {studente.nome} {studente.cognome}.")
            return False

