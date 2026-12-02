import json
import datetime
import os

REGISTRO_FILE = "registro_cred.json"  # Nome del file che contiene il registro delle credenziali

def carica_registro():
    """
    Carica il registro delle credenziali dal file JSON.
    Restituisce una lista di voci del registro.
    Se il file non esiste, restituisce una lista vuota.

    :return: Lista delle voci del registro.
    """
    if not os.path.exists(REGISTRO_FILE):
        return []  # File inesistente → registro vuoto

    with open(REGISTRO_FILE, "r") as f:
        return json.load(f)  # Carica il contenuto JSON

def salva_registro(dati):
    """
    Salva la lista delle voci del registro nel file JSON.

    :param dati: Lista delle voci da salvare nel registro.
    """
    with open(REGISTRO_FILE, "w") as f:
        json.dump(dati, f, indent=4)  # Salva in formato leggibile

def pubblica_su_registro(merkleroot, id_cred, did_universita, stato="ATTIVA"):
    """
    Aggiunge una nuova voce al registro delle credenziali e la salva su file.

    :param merkleroot: Merkle root della credenziale.
    :param id_cred: ID univoco della credenziale.
    :param did_universita: DID dell’università emittente.
    :param stato: Stato iniziale della credenziale (default: "ATTIVA").
    """
    registro = carica_registro()
    timestamp = datetime.datetime.now().isoformat()

    entry = {
        "merkleroot": merkleroot,
        "id_cred": id_cred,
        "did_universita": did_universita,
        "stato": stato,
        "timestamp": timestamp
    }

    registro.append(entry)
    salva_registro(registro)
    print(f"[✓] Credenziale {id_cred} pubblicata su registro con stato: {stato}")

def revoca_credenziale(id_cred, did_universita_chiamante):
    """
    Revoca una credenziale nel registro, se la richiesta proviene dall’università emittente.

    :param id_cred: ID della credenziale da revocare.
    :param did_universita_chiamante: DID dell’università che richiede la revoca.
    :return: True se la revoca è andata a buon fine, False altrimenti.
    """
    registro = carica_registro()
    trovata = False

    for entry in registro:
        if entry["id_cred"] == id_cred:
            if entry["did_universita"] != did_universita_chiamante:
                print(f"[✗] Errore: solo l’università {entry['did_universita']} può revocare questa credenziale.")
                return False
            entry["stato"] = "REVOCATA"
            entry["timestamp"] = datetime.datetime.now().isoformat()
            trovata = True
            break

    if trovata:
        salva_registro(registro)
        print(f"[!] Credenziale {id_cred} revocata con successo.")
        return True
    else:
        print(f"[✗] Credenziale {id_cred} non trovata.")
        return False
