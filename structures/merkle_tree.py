from cryptography.hazmat.primitives import hashes
import json
from typing import List
import hashlib

class MerkleTree:
    """
    Classe per la costruzione di un Merkle Tree a partire da una lista di foglie (dizionari).
    Ogni foglia è serializzata, hashata, e organizzata gerarchicamente fino alla root.
    """

    def __init__(self, leaves: List[dict]):
        """
        Inizializza il Merkle Tree e costruisce la root.

        :param leaves: lista di foglie (dizionari) da hashare e collegare
        """
        self.leaves = leaves  # Foglie originali (dati)
        self.hashed_leaves = [self._hash_leaf(leaf) for leaf in leaves]  # Hash delle foglie
        self.tree = []  # Struttura dell'albero: lista di livelli
        self.root = self._build_tree()  # Root del Merkle Tree

    @staticmethod
    def _hash_leaf(data: dict) -> str:
        """
        Calcola l'hash SHA-256 di una foglia (dizionario JSON serializzato).

        :param data: dizionario della foglia
        :return: hash esadecimale della foglia
        """
        json_str = json.dumps(data, sort_keys=True).encode()
        return hashlib.sha256(json_str).hexdigest()

    @staticmethod
    def _hash_pair(left: str, right: str) -> str:
        """
        Calcola l'hash SHA-256 della concatenazione di due hash esadecimali.

        :param left: hash sinistro in esadecimale
        :param right: hash destro in esadecimale
        :return: hash del nodo padre
        """
        left_bytes = bytes.fromhex(left)
        right_bytes = bytes.fromhex(right)
        return hashlib.sha256(left_bytes + right_bytes).hexdigest()

    def _build_tree(self) -> str:
        """
        Costruisce l’albero hashando i livelli fino alla root.

        :return: Merkle root (hash finale)
        """
        current_level = self.hashed_leaves.copy()
        self.tree.append(current_level)

        while len(current_level) > 1:
            if len(current_level) % 2 == 1:
                current_level.append(current_level[-1])  # duplicazione per completare la coppia

            next_level = []
            for i in range(0, len(current_level), 2):
                parent_hash = self._hash_pair(current_level[i], current_level[i + 1])
                next_level.append(parent_hash)
            current_level = next_level
            self.tree.append(current_level)

        return current_level[0]  # Root finale

    def get_root(self) -> str:
        """
        Restituisce la Merkle root dell’albero.

        :return: hash della root
        """
        return self.root

    def get_tree_levels(self) -> List[List[str]]:
        """
        Restituisce la struttura completa dell’albero, livello per livello.

        :return: lista di livelli (ognuno contenente hash)
        """
        return self.tree

    def get_proof(self, index: int) -> List[dict]:
        """
        Genera la Merkle proof per una foglia specifica.

        :param index: indice della foglia nella lista iniziale
        :return: lista di dizionari con hash e posizione ("left" o "right")
        """
        proof = []
        idx = index

        for level in self.tree[:-1]:
            if idx % 2 == 0:
                sibling_idx = idx + 1
                position = "right"
            else:
                sibling_idx = idx - 1
                position = "left"

            if sibling_idx < len(level):
                proof.append({
                    "hash": level[sibling_idx],
                    "position": position
                })

            idx = idx // 2

        return proof

    def __str__(self):
        """
        Rappresentazione testuale dell’albero Merkle, livello per livello.

        :return: stringa formattata
        """
        output = ["Merkle Tree Structure:"]
        max_level = len(self.tree)

        for level, nodes in enumerate(reversed(self.tree)):
            level_index = max_level - level - 1
            output.append(
                f"\nLevel {level_index} ({'Root' if level_index == max_level - 1 else 'Leaves' if level_index == 0 else 'Inner'}):")
            for i, h in enumerate(nodes):
                output.append(f"  [{i}] {h[:16]}...")  # mostra solo l'inizio dell'hash

        return '\n'.join(output)
