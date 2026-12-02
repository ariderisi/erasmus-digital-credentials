import re
import datetime
from datetime import datetime as date


class Validator:
    """
    Classe di supporto per la validazione dei dati anagrafici e accademici
    delle entità coinvolte nel progetto (studenti, esami, attività, ecc.).
    """

    def _validate_string(self, val, field):
        """Verifica che il valore sia una stringa non vuota."""
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Il campo '{field}' deve essere una stringa non vuota.")

    def _validate_integer(self, val, field):
        """Verifica che il valore sia un intero."""
        if not isinstance(val, int):
            raise ValueError(f"Il campo '{field}' deve essere un intero valido.")

    def _validate_only_char(self, val, field):
        """
        Verifica che il valore sia una stringa composta solo da lettere e spazi.

        :param val: stringa da controllare
        :param field: nome del campo da mostrare nell'errore
        """
        self._validate_string(val, field)
        if re.fullmatch(r"[A-Za-z ]+", val) is None:
            raise ValueError(f"Il campo '{field}' deve contenere solo lettere e spazi.")

    def _validate_sesso(self, val, field):
        """
        Verifica che il sesso sia 'm' o 'f' (case insensitive).

        :param val: valore da validare (m/f)
        :param field: nome del campo per messaggi di errore
        """
        self._validate_string(val, field)
        if val.casefold() not in {"m", "f"}:
            raise ValueError(f"Il campo '{field}' deve essere 'm' o 'f' (maiuscolo/minuscolo).")

    def _validate_date(self, val, field):
        """
        Verifica che la data sia in formato 'YYYY-MM-DD' e che sia valida.

        :param val: stringa della data
        :param field: nome del campo per messaggi di errore
        """
        if not isinstance(val, str):
            raise ValueError(f"Il campo '{field}' deve essere una stringa data nel formato YYYY-MM-DD.")
        try:
            datetime.date.fromisoformat(val)
        except Exception:
            raise ValueError(f"Il campo '{field}' deve essere una data valida nel formato YYYY-MM-DD.")

    def _validate_year(self, val, field):
        """
        Verifica che l’anno sia compreso tra il 2000 e l’anno corrente.

        :param val: anno da verificare
        :param field: nome del campo
        """
        self._validate_integer(val, field)
        current_year = date.now().year
        if not (2000 <= val <= current_year):
            raise ValueError(f"Il campo '{field}' deve essere un anno valido tra 2000 e {current_year}.")

    def _validate_voto(self, val, field):
        """
        Verifica che il voto sia un intero compreso tra 18 e 31.

        :param val: voto da verificare
        :param field: nome del campo
        """
        self._validate_integer(val, field)
        if val < 18 or val > 31:
            raise ValueError(f"Il campo '{field}' deve essere un intero compreso tra 18 e 31.")

    def _validate_exam(self, esame):
        """
        Verifica che un dizionario esame contenga tutti i campi richiesti e siano validi.

        Campi richiesti:
        - cod_corso
        - nome_corso
        - crediti_formativi
        - anno_frequentazione
        - voto
        - data_esame
        """
        required_keys = {"cod_corso", "nome_corso", "crediti_formativi", "anno_frequentazione", "voto", "data_esame"}
        if not isinstance(esame, dict) or not required_keys.issubset(esame):
            raise ValueError(f"Ogni esame deve contenere le chiavi: {required_keys}")

        self._validate_integer(esame["crediti_formativi"], "crediti_formativi")
        self._validate_voto(esame["voto"], "voto")
        self._validate_string(esame["nome_corso"], "nome_corso")
        self._validate_year(esame["anno_frequentazione"], "anno_frequentazione")
        self._validate_date(esame["data_esame"], "data_esame")

    def _validate_attività(self, att):
        """
        Verifica che un dizionario attività contenga tutti i campi richiesti e siano validi.

        Campi richiesti:
        - tipo_di_attività
        - tipo_formazione
        - nome_attività
        - durata
        """
        required_keys = {"tipo_di_attività", "tipo_formazione", "nome_attività", "durata"}
        if not isinstance(att, dict) or not required_keys.issubset(att):
            raise ValueError(f"Ogni attività extra deve contenere le chiavi: {required_keys}")

        self._validate_string(att["tipo_di_attività"], "tipo_di_attività")
        self._validate_string(att["tipo_formazione"], "tipo_formazione")
        self._validate_string(att["nome_attività"], "nome_attività")
        self._validate_integer(att["durata"], "durata")
