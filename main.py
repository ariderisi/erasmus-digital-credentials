from entities.student import Student
from entities.university import Universita
from functionalities.academic_registry import AcademicRegistry
from entities.accreditation_authority import AccreditationAuthority
from functionalities.validator import Validator
from credentials.credentials_registry import carica_registro, revoca_credenziale
from functionalities.wallet_crypto import decifra_wallet
from structures.merkle_tree import MerkleTree
from functionalities.crypto_utils import (
    firma_con_ecdsa, cifra_con_aes, cifra_chiave_asimmetrica
)
import os
import json
import time

# ============================
#     FASE 0 – INIZIALIZZAZIONE
# ============================
print("\n============================")
print(" FASE 0 – INIZIALIZZAZIONE")
print("============================")

validator = Validator()
universita_rennes = Universita("Rennes", "Université de Rennes", "Rennes", validator)
universita_salerno = Universita("Unisa", "Università di Salerno", "Fisciano", validator)
print("[✓] Inizializzate Università Rennes e Salerno.")

ente_accreditamento = AccreditationAuthority()
print("[✓] Inizializzata Root CA (Accreditation Authority).")

csr = universita_rennes.crea_csr()
cert_rennes, cert_root = ente_accreditamento.emetti_certificato_universita(csr)
universita_rennes.certificato = cert_rennes
print("[✓] Certificato assegnato a Rennes.")

registro_rennes = AcademicRegistry(validator)
universita_rennes.set_registro_accademico(registro_rennes)

# ============================
#     FASE 1 – CREAZIONE STUDENTI
# ============================
print("\n============================")
print(" FASE 1 – CREAZIONE STUDENTI")
print("============================")

studente1 = Student(validator, "Mario", "Rossi", "Italia", "2005-05-15", "M", "Salerno",
                    "RSSMRA05E15H703Z", cert_root, universita_rennes, universita_salerno)

studente2 = Student(validator, "Luisa", "Verdi", "Italia", "2004-04-20", "F", "Napoli",
                    "VRDLUI04D60F839L", cert_root, universita_rennes, universita_salerno)

studenti = [studente1, studente2]

for i, s in enumerate(studenti, 1):
    print(f"[✓] Studente {i} creato: {s.nome} {s.cognome}, CF: {s.cod_fiscale}")

# ============================
#     FASE 2 – IMMATRICOLAZIONE E DATI
# ============================
print("\n============================")
print(" FASE 2 – IMMATRICOLAZIONE E DATI")
print("============================")

# Studente 1
registro_rennes.immatricola_studente(studente1, corso="Ingegneria Informatica")
registro_rennes.aggiungi_esame(studente1, {
    "cod_corso": "INF101",
    "nome_corso": "Algoritmi e Protocolli per la Sicurezza",
    "crediti_formativi": 9,
    "anno_frequentazione": 2024,
    "voto": 30,
    "data_esame": "2025-07-01"
})
registro_rennes.aggiungi_esame(studente1, {
    "cod_corso": "INF202",
    "nome_corso": "Machine Learning",
    "crediti_formativi": 6,
    "anno_frequentazione": 2025,
    "voto": 28,
    "data_esame": "2025-07-18"
})
registro_rennes.aggiungi_attivita(studente1, {
    "tipo_di_attività": "Stage",
    "tipo_formazione": "Curricolare",
    "nome_attività": "Stage presso STMicroelectronics",
    "durata": 120
})

# Studente 2
registro_rennes.immatricola_studente(studente2, corso="Ingegneria Biomedica")
registro_rennes.aggiungi_esame(studente2, {
    "cod_corso": "BIO123",
    "nome_corso": "Fisiologia",
    "crediti_formativi": 8,
    "anno_frequentazione": 2024,
    "voto": 28,
    "data_esame": "2025-06-20"
})
registro_rennes.aggiungi_esame(studente2, {
    "cod_corso": "BIO456",
    "nome_corso": "Bioinformatica",
    "crediti_formativi": 6,
    "anno_frequentazione": 2025,
    "voto": 30,
    "data_esame": "2025-07-10"
})
registro_rennes.aggiungi_attivita(studente2, {
    "tipo_di_attività": "Progetto",
    "tipo_formazione": "Tirocinio interno",
    "nome_attività": "Progetto Human Machine Interface",
    "durata": 100
})

print("\n[✓] Dati accademici registrati.")

# ============================
#     FASE 3 – EMISSIONE
# ============================
print("\n============================")
print(" FASE 3 – EMISSIONE")
print("============================")

for i, s in enumerate(studenti, 1):
    s.richiedi_credenziale()

# ============================
#     FASE 4 – VISUALIZZA WALLET
# ============================
print("\n============================")
print(" FASE 4 – VISUALIZZA WALLET")
print("============================")

for i, s in enumerate(studenti, 1):
    print(f"\n[WALLET Studente {i}]")
    s.visualizza_wallet()
    

# ============================
#     FASE 5 – PRESENTAZIONE SELETTIVA
# ============================
print("\n============================")
print(" FASE 5 – PRESENTAZIONE SELETTIVA ")
print("============================")

for studente in studenti:
    foglie = decifra_wallet(studente.credenziale, studente.aes_key_wallet)

    # Presentiamo solo il primo esame per ciascuno
    foglie_scelte = []
    for f in foglie:
        if studente == studente1:
            if f.get("nome_corso") == "Algoritmi e Protocolli per la Sicurezza" or  (f.get("voto") == 30 and "voto" in f) or  f.get("crediti_formativi") == 9:
                foglie_scelte.append(f)
        else:
            if f.get("nome_corso") == "Fisiologia" or (f.get("voto") == 28 and "voto" in f) or f.get("crediti_formativi") == 8:
                foglie_scelte.append(f)

    pacchetto = studente.genera_pacchetto_selettivo(foglie_selezionate=foglie_scelte)
    universita_salerno.ricevi_presentazione(pacchetto, studente.public_key, universita_rennes.certificato)

# ============================
#     FASE 6 – STATO REGISTRO
# ============================
print("\n============================")
print(" FASE 6 – STATO FINALE DEL REGISTRO")
print("============================")

registro = carica_registro()
for idx, entry in enumerate(registro, 1):
    print(f"→ Credenziale {idx}:")
    print(f"   • ID        : {entry['id_cred']}")
    print(f"   • Root      : {entry['merkleroot'][:16]}...")
    print(f"   • Università: {entry['did_universita']}")
    print(f"   • Stato     : {entry['stato']}")
    print(f"   • Timestamp : {entry['timestamp']}\n")

# ============================
#     FASE 7 – MISURAZIONI + REVOCA
# ============================
print("\n============================")
print(" FASE 7 – MISURAZIONI")
print("============================")

# Merkle Tree
start = time.perf_counter()
merkle = MerkleTree(studente1.credenziale)
end = time.perf_counter()
tempo_merkle = (end - start)*1000


# Firma root
start = time.perf_counter()
firma = firma_con_ecdsa(bytes.fromhex(merkle.get_root()), universita_rennes.private_key)
end = time.perf_counter()
tempo_firma = (end - start)*1000


# Cifratura ibrida
aes_key = os.urandom(32)
start = time.perf_counter()
cifra_con_aes(studente1.credenziale, aes_key)
cifra_chiave_asimmetrica(aes_key, studente1.public_key_rsa)
end = time.perf_counter()
tempo_cifratura = (end - start)*1000


# Presentazione selettiva
foglie = decifra_wallet(studente1.credenziale, studente1.aes_key_wallet)
foglie_scelte = [f for f in foglie if
    f.get("nome_corso") == "Algoritmi e Protocolli per la Sicurezza" or
    (f.get("voto") == 30 and "voto" in f) or
    f.get("crediti_formativi") == 9
]
start = time.perf_counter()
pacchetto = studente1.genera_pacchetto_selettivo(foglie_selezionate=foglie_scelte)
end = time.perf_counter()
tempo_presentazione = (end - start)*1000


# Verifica presentazione
start = time.perf_counter()
universita_salerno.ricevi_presentazione(pacchetto, studente1.public_key, universita_rennes.certificato)
end = time.perf_counter()
tempo_verifica = (end - start)*1000

# Revoca
start = time.perf_counter()
universita_rennes.revoca_cred(studente1)
end = time.perf_counter()
tempo_revoca = (end - start)*1000

# Dimensioni
dim_cred = len(json.dumps(studente1.credenziale).encode()) / 1024
dim_wallet = len(json.dumps(studente1.wallet[-1]["data"]).encode()) / 1024
dim_pacchetto = len(json.dumps(pacchetto).encode()) / 1024


# RIEPILOGO
print("\n====== RIEPILOGO MISURAZIONI ======")
print(f"• Tempo creazione Merkle Tree:     {tempo_merkle:.2f} ms")
print(f"• Tempo firma della root:          {tempo_firma:.2f} ms")
print(f"• Tempo cifratura AES+RSA:         {tempo_cifratura:.2f} ms")
print(f"• Tempo generazione presentazione: {tempo_presentazione:.2f} ms")
print(f"• Tempo verifica presentazione:    {tempo_verifica:.2f} ms")
print(f"• Tempo revoca credenziale:        {tempo_revoca:.2f} ms")
print(f"• Dimensione credenziale JSON:     {dim_cred:.2f} KB")
print(f"• Dimensione credenziale cifrata:  {dim_wallet:.2f} KB")
print(f"• Dimensione pacchetto selettivo:  {dim_pacchetto:.2f} KB")


# ============================
#     FASE 8 – RIPRESENTAZIONE DOPO REVOCA
# ============================
print("\n============================")
print(" FASE 8 – RIPRESENTAZIONE DOPO REVOCA")
print("============================")

foglie = decifra_wallet(studente1.credenziale, studente1.aes_key_wallet)
foglie_scelte = [f for f in foglie if
    f.get("nome_corso") == "Algoritmi e Protocolli per la Sicurezza" or
    (f.get("voto") == 30 and "voto" in f) or
    f.get("crediti_formativi") == 9
]

pacchetto = studente1.genera_pacchetto_selettivo(foglie_selezionate=foglie_scelte)
universita_salerno.ricevi_presentazione(pacchetto, studente1.public_key, universita_rennes.certificato)


# ============================
#     FASE 9 – STATO REGISTRO
# ============================
print("\n============================")
print(" FASE 9 – STATO FINALE DEL REGISTRO")
print("============================")

registro = carica_registro()
for idx, entry in enumerate(registro, 1):
    print(f"→ Credenziale {idx}:")
    print(f"   • ID        : {entry['id_cred']}")
    print(f"   • Root      : {entry['merkleroot'][:16]}...")
    print(f"   • Università: {entry['did_universita']}")
    print(f"   • Stato     : {entry['stato']}")
    print(f"   • Timestamp : {entry['timestamp']}\n")
