from entities.digital_entity import DigitalEntity
from credentials.certificate_manager import CertificateManager

class AccreditationAuthority(DigitalEntity):
    """
    Autorità di Accreditamento che funge da Certification Authority (CA).
    Riceve richieste CSR dalle università e rilascia certificati X.509 firmati.
    """

    def __init__(self):
        """
        Inizializza l'autorità di accreditamento con:
        - una nuova coppia di chiavi RSA (4096 bit)
        - un gestore dei certificati per emissione e verifica
        """
        super().__init__()
        self.genera_coppia_chiavi(tipo="RSA", key_size=4096)
        self._cert_manager = CertificateManager(
            private_key=self.private_key,
            public_key=self.public_key
        )

    def get_certificato_root(self):
        """
        Restituisce il certificato X.509 root (autofirmato) dell'autorità.

        :return: Certificato root (x509.Certificate)
        """
        return self._cert_manager.get_root_cert()

    def emetti_certificato_universita(self, csr):
        """
        Emette un certificato per una università a partire da una CSR firmata.

        :param csr: Oggetto x509.CertificateSigningRequest fornito dall’università.
        :return: Tuple contenente (certificato universitario, certificato root)
        """
        return self._cert_manager.emetti_certificato_da_csr(csr)

    def verifica_certificato(self, certificato):
        """
        Verifica che il certificato fornito:
        - sia stato firmato dalla CA
        - non sia scaduto

        :param certificato: Oggetto x509.Certificate da validare
        :return: True se il certificato è valido, False altrimenti
        """
        return self._cert_manager.verifica_certificato(certificato)
