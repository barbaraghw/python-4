from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

def generar_llave(nombre):
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()

    # Guardar llave privada
    with open(f"llave_privada_{nombre}.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Guardar llave pública
    with open(f"llave_publica_{nombre}.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print(f"Llaves para {nombre} generadas y guardadas.")

# Generar llaves para el servidor y el cliente 2
generar_llave("servidor")
generar_llave("cliente2")
generar_llave("cliente1") 
generar_llave("cliente_X") 