from flask import Flask, request, jsonify, send_file
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import base64
import os
import json
from datetime import datetime

app = Flask(__name__)

# --- CONFIGURACIÓN DE RUTAS ---
ENCRYPTED_FOLDER = "encriptado"
DECRYPTED_FOLDER = "desencriptado"
METADATA_FILE = os.path.join(DECRYPTED_FOLDER, "metadata.json")

# --- Configuración y Carga de Claves ---
CLIENT_KEYS = {
    "cliente1@corporacion.com": "llave_publica_cliente1.pem", 
    "cliente2@corporacion.com": "llave_publica_cliente2.pem", 
    "cliente_x@corporacion.com": "llave_publica_cliente_X.pem",
}

SERVER_PRIVATE_KEY = None
try:
    with open("llave_privada_servidor.pem", "rb") as key_file:
        SERVER_PRIVATE_KEY = serialization.load_pem_private_key(key_file.read(), password=None)
    print("Clave privada del servidor cargada con éxito.")
except FileNotFoundError:
    print("ERROR: No se encontró 'llave_privada_servidor.pem'. El servidor no podrá desencriptar.")

# Inicializar metadata (base de datos simple en JSON)
def load_metadata():
    if not os.path.exists(METADATA_FILE):
        return []
    with open(METADATA_FILE, 'r') as f:
        return json.load(f)

def save_metadata(data):
    with open(METADATA_FILE, 'w') as f:
        json.dump(data, f, indent=4)

# --- Funciones de Criptografía ---

def verificar_firma(email, archivo_cifrado, firma):
    """Verifica la firma digital usando la clave pública del cliente."""
    # ... (código de verificación sin cambios) ...
    if email not in CLIENT_KEYS:
        return False, "Email de cliente no reconocido."
        
    client_pub_key_path = CLIENT_KEYS[email]
    
    try:
        with open(client_pub_key_path, "rb") as key_file:
            client_public_key = serialization.load_pem_public_key(key_file.read())
            
        client_public_key.verify(
            firma,
            archivo_cifrado,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True, "Firma verificada con éxito."
    except Exception as e:
        return False, f"Error en la verificación de la firma o clave no válida: {e}"

def desencriptar_archivo_hibrido(clave_cifrada, iv, archivo_cifrado):
    """Desencripta la clave simétrica y luego el archivo."""
    # ... (código de desencriptado sin cambios) ...
    if not SERVER_PRIVATE_KEY:
        raise Exception("Clave privada del servidor no disponible.")
        
    key = SERVER_PRIVATE_KEY.decrypt(
        clave_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    archivo_desencriptado = decryptor.update(archivo_cifrado) + decryptor.finalize()
    return archivo_desencriptado

# --- Endpoints de la API REST ---

## 1. POST /api/archivo: Recibe y GUARDA el archivo cifrado.
@app.route('/api/archivo', methods=['POST'])
def recibir_archivo():
    """Endpoint para recibir el archivo cifrado, verificar la firma y guardarlo."""
    data = request.json
    
    email = data.get('email')
    nombre_archivo = data.get('nombre_archivo', 'archivo_desconocido')
    
    try:
        clave_cifrada = data['clave_cifrada']
        iv = data['iv']
        archivo_cifrado_b64 = data['archivo_cifrado']
        firma = data['firma']
        
        # Decodificación de Base64 para verificación y guardado
        archivo_cifrado_bytes = base64.b64decode(archivo_cifrado_b64)
        firma_bytes = base64.b64decode(firma)
    except:
        return jsonify({"error": "Datos en Base64 malformados o incompletos."}), 400

    # 1. Verificar firma (Antes de guardar)
    verificado, mensaje_verif = verificar_firma(email, archivo_cifrado_bytes, firma_bytes)
    if not verificado:
        print(f"ERROR DE SEGURIDAD: {mensaje_verif} para el cliente {email}")
        return jsonify({"status": "rechazado", "motivo": mensaje_verif}), 403
    
    # 2. Guardar el archivo CIFRADO y su metadata de descifrado
    unique_id = datetime.now().strftime("%Y%m%d%H%M%S%f")
    file_prefix = f"{unique_id}_{email.split('@')[0]}"
    encrypted_filepath = os.path.join(ENCRYPTED_FOLDER, f"{file_prefix}_{nombre_archivo}.enc")
    
    # Payload para el descifrado
    decryption_payload = {
        "email": email,
        "nombre_original": nombre_archivo,
        "clave_cifrada": clave_cifrada,
        "iv": iv,
        "firma": firma,
        "timestamp": datetime.now().isoformat()
    }

    # Guardar archivo CIFRADO (contenido binario)
    with open(encrypted_filepath, 'wb') as f:
        f.write(archivo_cifrado_bytes)
    
    # Guardar metadata (en un archivo lateral JSON)
    metadata_path = os.path.join(ENCRYPTED_FOLDER, f"{file_prefix}_metadata.json")
    with open(metadata_path, 'w') as f:
        json.dump(decryption_payload, f, indent=4)
    
    print(f"ÉXITO: Archivo cifrado guardado en: {encrypted_filepath}")
    return jsonify({"status": "ok", "mensaje": f"Archivo cifrado y firmado guardado, pendiente de procesamiento."}), 200

## 2. GET /api/archivos/procesar: Procesa (Desencripta) los archivos cifrados.
@app.route('/api/archivos/procesar', methods=['GET'])
def procesar_archivos_cifrados():
    """Busca archivos cifrados, los desencripta, los guarda y retorna la lista."""
    processed_count = 0
    metadata_list = load_metadata()

    # Iterar sobre todos los archivos en la carpeta ENCRYPTED_FOLDER
    for filename in os.listdir(ENCRYPTED_FOLDER):
        if filename.endswith(".enc"):
            encrypted_filepath = os.path.join(ENCRYPTED_FOLDER, filename)
            
            # Buscar el archivo de metadata asociado
            base_name = filename.rsplit('_', 1)[0] 
            metadata_filename = f"{base_name}_metadata.json"
            metadata_path = os.path.join(ENCRYPTED_FOLDER, metadata_filename)
            
            if not os.path.exists(metadata_path):
                print(f"ERROR: Metadata no encontrada para {filename}. Archivo omitido.")
                continue

            try:
                with open(metadata_path, 'r') as f:
                    payload = json.load(f)

                # Cargar el contenido cifrado
                with open(encrypted_filepath, 'rb') as f:
                    archivo_cifrado_bytes = f.read()

                # Desencriptado Híbrido
                archivo_desencriptado = desencriptar_archivo_hibrido(
                    base64.b64decode(payload['clave_cifrada']), 
                    base64.b64decode(payload['iv']), 
                    archivo_cifrado_bytes
                )
                
                # 3. Guardar el archivo DESENCRIPTADO
                decrypted_filename = payload['nombre_original']
                decrypted_filepath = os.path.join(DECRYPTED_FOLDER, decrypted_filename)
                
                # Asegurar un nombre único si ya existe (opcional pero recomendado)
                unique_decrypted_filename = f"{base_name}_{decrypted_filename}"
                decrypted_filepath = os.path.join(DECRYPTED_FOLDER, unique_decrypted_filename)

                with open(decrypted_filepath, 'wb') as f:
                    f.write(archivo_desencriptado)
                
                # 4. Actualizar metadata para el visor
                new_entry = {
                    "id": len(metadata_list),
                    "email": payload['email'],
                    "nombre_guardado": unique_decrypted_filename,
                    "nombre_original": payload['nombre_original'],
                    "tamano_bytes": len(archivo_desencriptado),
                    "timestamp": datetime.now().isoformat(),
                    "preview": archivo_desencriptado[:50].hex() + "..." 
                }
                metadata_list.append(new_entry)
                processed_count += 1

                # 5. Mover/Eliminar archivos cifrados (para evitar reprocesar)
                os.remove(encrypted_filepath)
                os.remove(metadata_path)

            except Exception as e:
                print(f"ERROR al procesar {filename}: {e}")
                # Podrías mover los archivos fallidos a una carpeta "errores"

    save_metadata(metadata_list)
    print(f"Procesamiento finalizado. {processed_count} archivos desencriptados.")
    
    # Devolver la lista final para el visor
    return jsonify(metadata_list), 200


## 3. GET /api/descargar/<nombre>: Permite descargar el archivo desencriptado.
@app.route('/api/descargar/<string:filename>', methods=['GET'])
def descargar_archivo_desencriptado(filename):
    """
    Endpoint para descargar el archivo desencriptado completo por su nombre guardado.
    """
    filepath = os.path.join(DECRYPTED_FOLDER, filename)
    
    if not os.path.exists(filepath):
        return jsonify({"error": f"Archivo no encontrado: {filename}"}), 404
        
    try:
        # Usamos send_file para enviar el archivo directamente sin archivos temporales extra
        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename,
            mimetype='application/octet-stream' 
        )
    except Exception as e:
        print(f"Error en descarga de {filename}: {e}")
        return jsonify({"error": f"Error al preparar la descarga: {e}"}), 500

if __name__ == '__main__':
    # Asegurar que las carpetas existan al inicio
    if not os.path.exists(ENCRYPTED_FOLDER):
        os.makedirs(ENCRYPTED_FOLDER)
    if not os.path.exists(DECRYPTED_FOLDER):
        os.makedirs(DECRYPTED_FOLDER)
        
    app.run(debug=True, port=5000)