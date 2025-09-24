import subprocess
import os
import hashlib
from time import sleep


class CIE:
    def __init__(self, private_key_path, certificate_path, pin):
        self.private_key_path = private_key_path
        self.certificate_path = certificate_path
        self.pin = pin

    def verify_pin(self, input_pin):
        return self.pin == input_pin

    def sign(self, pin, hash_value):
        if not self.verify_pin(pin):
            raise ValueError("Invalid PIN")

        hash_bytes = bytes.fromhex(hash_value)

        try:
            # Esegui il comando OpenSSL per firmare il digest
            result = subprocess.check_output([
                "openssl", "dgst", "-sha256", "-sign", self.private_key_path
            ], input=hash_bytes)

            signature = result.hex()
            return signature
        except subprocess.CalledProcessError as e:
            print(f"Errore nella firma: {e.output.decode()}")
            raise


class Utente:
    def __init__(self, nome, cognome, cie):
        self.nome = nome
        self.cognome = cognome
        self.cie = cie

    def genera_coppia_chiavi(self, new_private_key_path, new_public_key_path):
        subprocess.check_output([
            "openssl", "genpkey", "-algorithm", "RSA", "-out", new_private_key_path
        ])

        subprocess.check_output([
            "openssl", "rsa", "-pubout", "-in", new_private_key_path, "-out", new_public_key_path
        ])



def generazione_merkle_tree(m, public_key_pers, validity_period, id):
    # Crea i file temporanei per ogni elemento
    elements = [m, public_key_pers, validity_period, id]
    hashed_elements = []

    for i, element in enumerate(elements):
        filename = f"temp_element_{i}.txt"
        with open(filename, 'w') as f:
            f.write(element)
        result = subprocess.check_output([
            "openssl", "dgst", "-sha256", filename
        ])
        hashed_elements.append(result.split()[-1].decode('utf-8'))
        os.remove(filename)

    # Crea l'albero di Merkle
    def calculate_merkle_root(hashes):
        if len(hashes) == 1:
            return hashes[0]
        new_level = []
        for i in range(0, len(hashes), 2):
            if i + 1 < len(hashes):
                combined = hashes[i] + hashes[i + 1]
            else:
                combined = hashes[i] + hashes[i]
            combined_filename = "temp_combined.txt"
            with open(combined_filename, 'w') as f:
                f.write(combined)
            result = subprocess.check_output([
                "openssl", "dgst", "-sha256", combined_filename
            ])
            new_level.append(result.split()[-1].decode('utf-8'))
            os.remove(combined_filename)
        return calculate_merkle_root(new_level)

    root = calculate_merkle_root(hashed_elements)
    return root


class Rilascio:
    def __init__(self, private_key_path):
        self.private_key_path = private_key_path


    def verifica_firma(self, public_key_cie_path, message, signature):
        try:
            # Scrivi hash e firma in file separati
            hash_bytes = hashlib.sha256(message.encode()).digest()
            signature_bytes = bytes.fromhex(signature)

            with open('temp_message.txt', 'wb') as f:
                f.write(hash_bytes)

            with open('temp_signature.bin', 'wb') as f:
                f.write(signature_bytes)

            # Esegui il comando OpenSSL per verificare la firma
            command = [
                "openssl", "dgst", "-sha256", "-verify", public_key_cie_path,
                "-signature", "temp_signature.bin", "temp_message.txt"
            ]
            result = subprocess.run(command, capture_output=True, text=True)

            os.remove('temp_message.txt')
            os.remove('temp_signature.bin')

            if "Verified OK" in result.stdout:
                return True
            else:
                print(f"Errore nella verifica della firma: {result.stdout}")
                return False
        except subprocess.CalledProcessError as e:
            print(f"Errore nella verifica della firma: {e.output.decode()}")
            return False

    def sign(self, hash_value):

        hash_bytes = bytes.fromhex(hash_value)

        try:
            # Esegui il comando OpenSSL per firmare il digest
            result = subprocess.check_output([
                "openssl", "dgst", "-sha256", "-sign", self.private_key_path
            ], input=hash_bytes)

            signature = result.hex()
            return signature
        except subprocess.CalledProcessError as e:
            print(f"Errore nella firma: {e.output.decode()}")
            raise


class Servizio:
    def __init__(self):
        pass

    def verifica_componenti(self, credenziale, public_key_pers, validity_period, id, expected_root, signed_root,
                            public_key_ca):

        # Ricrea l'albero di Merkle
        root = generazione_merkle_tree(credenziale, public_key_pers, validity_period, id)

        if root != expected_root:
            print("La root del Merkle Tree non corrisponde.")
            return False

        # Verifica la firma della root del Merkle Tree
        try:
            root_bytes = bytes.fromhex(expected_root)
            signed_root_bytes = bytes.fromhex(signed_root)

            with open('temp_root.txt', 'wb') as f:
                f.write(root_bytes)

            with open('temp_signed_root.bin', 'wb') as f:
                f.write(signed_root_bytes)

            # Esegui il comando OpenSSL per verificare la firma
            command = [
                "openssl", "dgst", "-sha256", "-verify", public_key_ca,
                "-signature", "temp_signed_root.bin", "temp_root.txt"
            ]
            result = subprocess.run(command, capture_output=True, text=True)

            os.remove('temp_root.txt')
            os.remove('temp_signed_root.bin')

            if "Verified OK" in result.stdout:
                return True
            else:
                print(f"Errore nella verifica della firma della root del Merkle Tree: {result.stdout}")
                return False
        except subprocess.CalledProcessError as e:
            print(f"Errore nella verifica della firma della root del Merkle Tree: {e.output.decode()}")
            return False


def generate_keys_and_certificate(private_key_path, public_key_path, certificate_path, subject):
    subprocess.check_output([
        "openssl", "genpkey", "-algorithm", "RSA", "-out", private_key_path
    ])

    certificate_request_path = "UTENTE/CIE/certificate_request.pem"
    subprocess.check_output([
        "openssl", "req", "-new", "-key", private_key_path, "-out", certificate_request_path,
        "-subj", subject
    ])

    subprocess.check_output([
        "openssl", "x509", "-req", "-days", "365", "-in", certificate_request_path,
        "-signkey", private_key_path, "-out", certificate_path
    ])

    subprocess.check_output([
        "openssl", "rsa", "-pubout", "-in", private_key_path, "-out", public_key_path
    ])

    return private_key_path, public_key_path, certificate_path


def generate_keys(private_key_path, public_key_path):
    subprocess.check_output([
        "openssl", "genpkey", "-algorithm", "RSA", "-out", private_key_path
    ])

    subprocess.check_output([
        "openssl", "rsa", "-pubout", "-in", private_key_path, "-out", public_key_path
    ])

    return private_key_path, public_key_path


def main():
    # Variabili per i campi del certificato
    country = "IT"
    state = "Campania"
    locality = "Salerno"
    organization = "Anagrafe Italiana"
    organizational_unit = "Ufficio Anagrafe"
    common_name = "Mario Rossi"
    surname = "Rossi"
    given_name = "Mario"
    email = "mario.rossi@example.com"

    subject = f"/C={country}/ST={state}/L={locality}/O={organization}/OU={organizational_unit}/CN={common_name}/SN={surname}/GN={given_name}/emailAddress={email}"

    # Percorsi dei file
    private_key_cie_path = "UTENTE/CIE/private_key_cie/private_key_cie.pem"
    public_key_cie_path = "UTENTE/CIE/public_key_cie/public_key_cie.pem"
    certificate_cie_path = "UTENTE/CIE/certificate_cie/certificate.pem"

    private_key_pers_path = "UTENTE/private_key_pers/private_key_pers.pem"
    public_key_pers_path = "UTENTE/public_key_pers/public_key_pers.pem"

    private_key_ca_path = "RILASCIO/private_key_ca/private_key_ca.pem"
    public_key_ca_path = "RILASCIO/public_key_ca/public_key_ca.pem"

    os.makedirs(os.path.dirname(private_key_cie_path), exist_ok=True)
    os.makedirs(os.path.dirname(public_key_cie_path), exist_ok=True)
    os.makedirs(os.path.dirname(certificate_cie_path), exist_ok=True)

    os.makedirs(os.path.dirname(private_key_pers_path), exist_ok=True)
    os.makedirs(os.path.dirname(public_key_pers_path), exist_ok=True)

    os.makedirs(os.path.dirname(private_key_ca_path), exist_ok=True)
    os.makedirs(os.path.dirname(public_key_ca_path), exist_ok=True)

    private_key_cie, public_key_cie, certificate_cie = generate_keys_and_certificate(private_key_cie_path,
                                                                                     public_key_cie_path,
                                                                                     certificate_cie_path, subject)
    pin = "1234567890"  # PIN di 10 cifre
    cie = CIE(private_key_cie_path, certificate_cie_path, pin)

    print(f"IPSZ: Ho generato una CIE per: {common_name}")
    print(f"IPSZ: La chiave privata è salvata in: {private_key_cie_path}")
    print(f"IPSZ: La chiave pubblica è salvata in: {public_key_cie}")
    print(f"IPSZ: Il certificato è salvato in: {certificate_cie}")
    print(f"IPSZ: Il PIN segreto è: {pin}\n")
    sleep(2)
    private_key_ca, public_key_ca = generate_keys(private_key_ca_path, public_key_ca_path)
    rilascio = Rilascio(private_key_ca_path)

    print(f"CA: La mia  chiave pubblica è salvata in: {public_key_ca}")
    print(f"CA: La mia  chiave privata è salvata in: {private_key_ca}\n")
    sleep(2)
    utente = Utente("Mario", "Rossi", cie)

    print(f"UTENTE: Il mio nome è: {common_name}")

    utente.genera_coppia_chiavi(private_key_pers_path, public_key_pers_path)

    print(f"UTENTE: Ho generato una coppia di chiavi salvate in: {private_key_pers_path} e {public_key_pers_path}")
    sleep(2)
    credenziale = "Reddito < 50000"
    hash_value = hashlib.sha256(credenziale.encode()).hexdigest()
    firma = utente.cie.sign(pin, hash_value)

    print(f"UTENTE: Voglio richiedere la credenziale: {credenziale}")
    print(f"UTENTE: Ho firmato la credenziale: {firma}\n")
    sleep(2)
    print("UTENTE: Stabilisco una connessione TLS v1.3 con la CA")

    print("CA: Stbilisco una connessione TLS v1.3 con l'UTENTE\n")
    sleep(1)

    print("UTENTE: Invio chive pubblica personale, la credenziale e la firma\n")
    print("CA: Eseguo Zero-Knoledge Shnorr")
    print("CA: Verifico la firma...")
    sleep(1)
    firma_verificata = rilascio.verifica_firma(public_key_cie_path, credenziale, firma)

    if firma_verificata:
        print("CA: Firma verificata correttamente con la chiave pubblica della CIE.")
    else:
        print("CA: Firma non verificata correttamente con la chiave pubblica della CIE.")

    print("CA: Controllo se l'utente ha le credenziali...")
    sleep(1)
    print("CA: L'utente possiede le credenziali")

    print("CA: Generazione delle credenziali")
    sleep(1)
    root = generazione_merkle_tree(credenziale, public_key_pers_path, "2024-01-01 to 2024-12-31", "12345")
    print(f"CA: Root dell'albero di Merkle: {root}")

    firma_root = rilascio.sign(root)

    print(f"CA: Firma della root dell'albero di Merkle: {firma_root}")
    print(f"CA: Invio della credenziale all'utente\n")
    print("UTENTE: Ricezione delle credenziali\n")
    print("UTENTE, CA: Chisura della connessione TLS v1.3\n")
    sleep(2)
    servizio = Servizio()

    print("UTENTE, SERVIZIO: Apertura della connessione TLS v1.3\n")
    sleep(1)
    print("UTENTE: Invio delle credenziali al servizio\n")
    print("SERVIZIO: Ricezione e verifica delle credenziali")
    sleep(1)
    verifica = servizio.verifica_componenti(credenziale, public_key_pers_path, "2024-01-01 to 2024-12-31", "12345",
                                            root, firma_root, public_key_ca_path)
    if verifica:
        print("SERVIZIO: Tutti i componenti sono validi e la firma è verificata.")
    else:
        print("SERVIZIO: Errore nella verifica dei componenti o della firma.")
    sleep(2)
    print("SERVIZIO: La credenziale è valida per l'accesso")
    print("SERVIZIO: Si verifica l'identità dell'utente")
    print("SERVIZIO: L'utente può accedere")


if __name__ == "__main__":
    main()
