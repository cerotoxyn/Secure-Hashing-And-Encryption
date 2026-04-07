import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend


# -----------------------------
# SHA-256 HASHING
# -----------------------------

def hash_string():
    text = input("Enter a string to hash: ")
    hash_value = hashlib.sha256(text.encode()).hexdigest()
    print("SHA-256 Hash:", hash_value)


def hash_file():
    file_name = input("Enter the file name/path: ")

    try:
        with open(file_name, "rb") as file:
            file_data = file.read()
            hash_value = hashlib.sha256(file_data).hexdigest()
            print("SHA-256 File Hash:", hash_value)
    except FileNotFoundError:
        print("File not found.")


# -----------------------------
# CAESAR CIPHER
# -----------------------------

def caesar_encrypt(text, shift):
    result = ""

    for char in text:
        if char.isalpha():
            if char.isupper():
                new_char = chr((ord(char) - ord('A') + shift) % 26 + ord('A'))
            else:
                new_char = chr((ord(char) - ord('a') + shift) % 26 + ord('a'))
            result += new_char
        else:
            result += char

    return result


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


def cipher_menu():
    text = input("Enter text: ")
    shift = int(input("Enter shift value: "))

    print("1. Encrypt")
    print("2. Decrypt")
    choice = input("Choose an option: ")

    if choice == "1":
        encrypted = caesar_encrypt(text, shift)
        print("Encrypted text:", encrypted)
    elif choice == "2":
        decrypted = caesar_decrypt(text, shift)
        print("Decrypted text:", decrypted)
    else:
        print("Invalid choice.")


# -----------------------------
# DIGITAL SIGNATURE
# -----------------------------

def generate_keys():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    public_key = private_key.public_key()

    # Save private key
    with open("private_key.pem", "wb") as priv_file:
        priv_file.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
        )

    # Save public key
    with open("public_key.pem", "wb") as pub_file:
        pub_file.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    print("Keys generated and saved as private_key.pem and public_key.pem")


def sign_message():
    message = input("Enter a message to sign: ")

    try:
        with open("private_key.pem", "rb") as key_file:
            private_key = serialization.load_pem_private_key(
                key_file.read(),
                password=None,
                backend=default_backend()
            )

        signature = private_key.sign(
            message.encode(),
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        with open("signature.sig", "wb") as sig_file:
            sig_file.write(signature)

        print("Message signed successfully.")
        print("Signature saved in signature.sig")

    except FileNotFoundError:
        print("Private key not found. Generate keys first.")


def verify_signature():
    message = input("Enter the original message to verify: ")

    try:
        with open("public_key.pem", "rb") as key_file:
            public_key = serialization.load_pem_public_key(
                key_file.read(),
                backend=default_backend()
            )

        with open("signature.sig", "rb") as sig_file:
            signature = sig_file.read()

        public_key.verify(
            signature,
            message.encode(),
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        print("Signature is valid. The message was verified.")

    except FileNotFoundError:
        print("Public key or signature file not found.")
    except Exception:
        print("Signature is NOT valid.")


# -----------------------------
# MAIN MENU
# -----------------------------

def main():
    while True:
        print("\n--- Security Tools App ---")
        print("1. Generate SHA-256 hash for a string")
        print("2. Generate SHA-256 hash for a file")
        print("3. Caesar cipher encrypt/decrypt")
        print("4. Generate RSA public/private keys")
        print("5. Sign a message")
        print("6. Verify a signature")
        print("7. Exit")

        choice = input("Enter your choice: ")

        if choice == "1":
            hash_string()
        elif choice == "2":
            hash_file()
        elif choice == "3":
            cipher_menu()
        elif choice == "4":
            generate_keys()
        elif choice == "5":
            sign_message()
        elif choice == "6":
            verify_signature()
        elif choice == "7":
            print("Exiting program.")
            break
        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()