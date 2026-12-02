import uuid

class AcademicRegistry:
    """
    Registro accademico interno di un'università.
    Tiene traccia degli studenti immatricolati, degli esami sostenuti
    e delle attività formative aggiuntive.
    """

    def __init__(self, validator):
        self.validator = validator  # Oggetto per validazioni formali
        self.studenti = []  # Lista delle entry accademiche degli studenti

    def immatricola_studente(self, studente, corso):
        """
        Registra uno studente nel registro accademico.

        :param studente: oggetto Student da immatricolare
        :param corso: nome del corso di studio (es. "Ingegneria Informatica")
        """
        entry = {
            "id_locale": str(uuid.uuid4()),  # ID univoco locale
            "codice_fiscale": studente.cod_fiscale,
            "corso": corso,
            "esami": [],
            "attivita": []
        }
        self.studenti.append(entry)
        print(f"\n[REGISTRO] {studente.nome} {studente.cognome} immatricolato in '{corso}'.")

    def aggiungi_esame(self, studente, esame):
        """
        Aggiunge un esame sostenuto da uno studente.

        :param studente: oggetto Student
        :param esame: dizionario con chiavi come 'nome_corso', 'voto', 'crediti_formativi'
        """
        self.validator._validate_exam(esame)
        entry = self._trova_entry(studente)
        if entry:
            if esame not in entry["esami"]:
                entry["esami"].append(esame)
                print(f"[REGISTRO] Esame '{esame['nome_corso']}' aggiunto per {studente.cod_fiscale}.")
        else:
            print(f"[!] Studente non trovato nel registro.")

    def aggiungi_attivita(self, studente, attivita):
        """
        Aggiunge un'attività formativa aggiuntiva (es. stage, tirocinio) svolta dallo studente.

        :param studente: oggetto Student
        :param attivita: dizionario con chiavi come 'nome_attività', 'descrizione', ecc.
        """
        self.validator._validate_attività(attivita)
        entry = self._trova_entry(studente)
        if entry:
            if attivita not in entry["attivita"]:
                entry["attivita"].append(attivita)
                print(f"[REGISTRO] Attività '{attivita['nome_attività']}' aggiunta per {studente.cod_fiscale}.")
        else:
            print(f"[!] Studente non trovato nel registro.")

    def get_dati_accademici(self, studente):
        """
        Recupera i dati accademici dello studente necessari per la generazione della credenziale.

        :param studente: oggetto Student
        :return: tupla (corso, lista esami, lista attività)
        """
        entry = self._trova_entry(studente)
        if entry:
            return entry["corso"], entry["esami"], entry["attivita"]
        raise ValueError(f"[✗] Nessun dato accademico trovato per {studente.cod_fiscale}")

    def _trova_entry(self, studente):
        """
        Cerca l'entry dello studente nel registro.

        :param studente: oggetto Student
        :return: dizionario contenente i dati dello studente, se trovato, altrimenti None
        """
        return next((s for s in self.studenti if s["codice_fiscale"] == studente.cod_fiscale), None)
