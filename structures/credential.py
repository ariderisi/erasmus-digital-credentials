import uuid
import datetime

class Credential:
    """
    Rappresenta una credenziale accademica digitale emessa da un'università.
    La struttura rispetta il modello definito nel WP1 del progetto APS.
    """

    def __init__(self, validator, id_studente, emittente, universita_destinataria, corso, esami, attivita=None):
        """
        Inizializza una nuova credenziale con i dati accademici forniti.

        :param validator: oggetto per la validazione dei campi
        :param id_studente: codice fiscale dello studente
        :param emittente: nome dell’università emittente
        :param universita_destinataria: nome dell’università destinataria
        :param corso: nome del corso di studi
        :param esami: lista di esami sostenuti (dizionari)
        :param attivita: lista opzionale di attività svolte (dizionari)
        """
        self.id_cred = str(uuid.uuid4())  # ID univoco della credenziale
        self.data_cred = datetime.date.today().isoformat()  # Data di emissione
        self.id_studente = id_studente
        self.emittente = emittente
        self.universita_destinataria = universita_destinataria
        self.corso = corso
        self.firma_digitale = None
        self.stato = "ATTIVA"

        self.esami_svolti = []
        for esame in esami:
            validator._validate_exam(esame)
            self.esami_svolti.append(esame)

        self.attivita_svolte = []
        if attivita:
            for att in attivita:
                validator._validate_attività(att)
                self.attivita_svolte.append(att)

    def set_firma_digitale(self, firma):
        """
        Imposta la firma digitale della credenziale.

        :param firma: stringa della firma digitale
        """
        self.firma_digitale = firma

    def set_stato(self, stato):
        """
        Aggiorna lo stato della credenziale.

        :param stato: 'ATTIVA' o 'REVOCATA'
        """
        if stato.upper() in {"ATTIVA", "REVOCATA"}:
            self.stato = stato.upper()
        else:
            raise ValueError("Lo stato deve essere 'ATTIVA' o 'REVOCATA'.")

    def to_leaf_list(self):
        """
        Converte la credenziale in una lista di dizionari "piatti",
        ciascuno rappresentante una foglia per la costruzione del Merkle Tree.

        :return: lista di foglie (dict)
        """
        foglie = [
            {"ID_credenziale": self.id_cred},
            {"Data_cred": self.data_cred},
            {"ID_studente": self.id_studente},
            {"Emittente": self.emittente},
            {"Firma_digitale": self.firma_digitale},
            {"Universita_destinataria": self.universita_destinataria},
            {"Corso": self.corso},
            {"Stato": self.stato}
        ]

        for esame in self.esami_svolti:
            for k, v in esame.items():
                foglie.append({k: v})

        for att in self.attivita_svolte:
            for k, v in att.items():
                foglie.append({k: v})

        return foglie

    def to_dict(self):
        """
        Converte la credenziale in formato dizionario completo,
        utile per la serializzazione JSON o visualizzazione.

        :return: rappresentazione completa della credenziale
        """
        return {
            "ID_credenziale": self.id_cred,
            "Data_cred": self.data_cred,
            "ID_studente": self.id_studente,
            "Emittente": self.emittente,
            "Firma_digitale": self.firma_digitale,
            "Universita_destinataria": self.universita_destinataria,
            "Corso": self.corso,
            "Esami_svolti": self.esami_svolti,
            "Attivita_svolte": self.attivita_svolte,
            "Stato": self.stato
        }

    def __str__(self):
        """
        Ritorna una stringa leggibile con informazioni chiave della credenziale.
        """
        return (
            f"Credenziale #{self.id_cred} - Stato: {self.stato}\n"
            f"Studente: {self.id_studente} | Corso: {self.corso}\n"
            f"Emittente: {self.emittente} → Destinataria: {self.universita_destinataria}\n"
            f"Data rilascio: {self.data_cred} | Firma: {'✓' if self.firma_digitale else '✗'}"
        )
