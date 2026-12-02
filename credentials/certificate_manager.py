import datetime
from typing import List
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

class CertificateManager:
    """
    Gestore dei certificati digitali X.509.
    Si occupa della firma delle richieste CSR e della verifica dei certificati.
    """

    def __init__(self, private_key, public_key):
        """
        Inizializza il gestore dei certificati con la coppia di chiavi della CA.

        :param private_key: Chiave privata per firmare i certificati.
        :param public_key: Chiave pubblica da includere nel certificato root.
        """
        self._private_key = private_key  # Chiave privata della CA
        self._public_key = public_key    # Chiave pubblica della CA
        self._certificati_uni: List[dict] = []  # Registro dei certificati emessi
        self._generate_root_cert()  # Genera il certificato root autofirmato

    def _generate_root_cert(self):
        """
        Genera un certificato root X.509 autofirmato (valido per 10 anni).
        """
        # Definisce il soggetto e l'emittente (issuer) come la CA stessa (autofirmato)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IT"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Ente di Accreditamento"),
            x509.NameAttribute(NameOID.COMMON_NAME, "RootCA AccreditationAuthority"),
        ])

        # Costruisce il certificato root
        self.root_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)  # Soggetto del certificato
            .issuer_name(issuer)    # Emittente del certificato (la CA stessa)
            .public_key(self._public_key)  # Chiave pubblica della CA
            .serial_number(x509.random_serial_number())  # Numero seriale univoco
            .not_valid_before(datetime.datetime.utcnow())  # Inizio validità
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))  # Fine validità (10 anni)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),  # È una CA
                critical=True
            )
            .sign(self._private_key, hashes.SHA256())  # Firma con la chiave privata della CA
        )

    def get_root_cert(self):
        """
        Restituisce il certificato root dell'autorità di certificazione.

        :return: x509.Certificate
        """
        return self.root_cert

    def emetti_certificato_da_csr(self, csr):
        """
        Emette un certificato X.509 per un’università a partire da una CSR.

        :param csr: Oggetto CertificateSigningRequest firmato dall’università.
        :return: Tupla (certificato dell’università, certificato root).
        """
        # Estrae soggetto e chiave pubblica dal CSR
        subject = csr.subject
        public_key = csr.public_key()

        # Firma il certificato
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.root_cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))  # 1 anno
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(self._private_key, hashes.SHA256())
        )

        # Salva nel registro dei certificati emessi
        common_name = subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self._certificati_uni.append({
            "id_university": common_name,
            "certificate": cert,
            "revoked": None
        })

        print(f"[✓] Certificato emesso per {common_name}")
        return cert, self.root_cert

    def verifica_certificato(self, certificato):
        """
        Verifica la firma del certificato e la sua validità temporale.

        :param certificato: x509.Certificate da controllare.
        :return: True se valido e non scaduto, False altrimenti.
        """
        try:
            # Verifica firma con la chiave pubblica della root
            self.root_cert.public_key().verify(
                certificato.signature,
                certificato.tbs_certificate_bytes,
                certificato.signature_hash_algorithm
            )

            # Verifica la validità temporale
            now = datetime.datetime.utcnow()
            if certificato.not_valid_before <= now <= certificato.not_valid_after:
                print("[✓] Certificato valido e non scaduto.")
                return True
            else:
                print("[!] Certificato valido ma SCADUTO.")
                return False

        except Exception as e:
            print(f"[✗] Verifica certificato fallita: {e}")
            return False
