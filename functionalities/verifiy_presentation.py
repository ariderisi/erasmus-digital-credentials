import hashlib
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from credentials.credentials_registry import carica_registro

def verifica_presentazione(pacchetto: dict, pubkey_studente, cert_univ) -> bool:
    """
    Verifica la validità di una presentazione selettiva ricevuta da uno studente.

    Controlla:
    - la firma dello studente sulla presentazione
    - la validità della Merkle proof per ogni foglia
    - la firma dell’università emittente sulla Merkle Root
    - la presenza e lo stato attivo della credenziale nel registro pubblico

    :param pacchetto: dizionario contenente dati selettivi e prove
    :param pubkey_studente: chiave pubblica ECDSA dello studente
    :param cert_univ: certificato X.509 dell’università emittente
    :return: True se la presentazione è valida, False altrimenti
    """
    try:
        print("→ Inizio verifica presentazione...")

        # Verifica firma dello studente
        pacchetto_senza_firma = pacchetto.copy()
        firma_studente = pacchetto_senza_firma.pop("firma_studente")
        digest = hashlib.sha256(json.dumps(pacchetto_senza_firma, sort_keys=True).encode()).digest()

        pubkey_studente.verify(
            bytes.fromhex(firma_studente),
            digest,
            ec.ECDSA(hashes.SHA256())
        )
        print("[✓] Firma dello studente verificata.")

        # Verifica Merkle proof per ogni foglia
        for item in pacchetto["dati"]:
            digest = hashes.Hash(hashes.SHA256())
            foglia_serializzata = json.dumps(item["foglia"], sort_keys=True).encode()
            digest.update(foglia_serializzata)
            h = digest.finalize()

            print(f"\n→ Verifica foglia: {item['foglia']}")
            print(f"  • Hash iniziale foglia: {h.hex()}")

            # Ricostruzione Merkle root dal percorso di prova
            for sibling in item["path"]:
                s = bytes.fromhex(sibling["hash"])
                if sibling["position"] == "right":
                    h = hashlib.sha256(h + s).digest()
                else:
                    h = hashlib.sha256(s + h).digest()

            print(f"  • Hash finale dopo Merkle path: {h.hex()}")
            print(f"  • Merkle root attesa:         {pacchetto['merkleroot']}")

            if h.hex() != pacchetto["merkleroot"]:
                raise ValueError(f"Merkle root non combacia per foglia '{item['foglia']}'.")

        print("\n[✓] Merkle proof verificata per tutti i campi.")

        # Verifica firma dell’università sulla Merkle root
        cert_univ.public_key().verify(
            bytes.fromhex(pacchetto["firma_root_universita"]),
            bytes.fromhex(pacchetto["merkleroot"]),
            ec.ECDSA(hashes.SHA256())
        )
        print("[✓] Firma dell’università emittente verificata.")

        # Verifica presenza e stato della credenziale nel registro pubblico
        registro = carica_registro()
        entry = next((e for e in registro if e["id_cred"] == pacchetto["id_cred"]), None)
        if not entry:
            raise ValueError("Credenziale non trovata nel registro.")
        if entry["merkleroot"] != pacchetto["merkleroot"]:
            raise ValueError("Merkleroot non corrisponde al registro.")
        if entry["stato"] != "ATTIVA":
            raise ValueError("Credenziale non è attiva.")

        print("[✓] Registro verificato: credenziale valida e attiva.")
        return True

    except Exception as e:
        print(f"[✗] Verifica fallita: {type(e).__name__}: {e}")
        return False
