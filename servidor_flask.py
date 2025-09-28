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
# La metadata de la lista de archivos desencriptados se guarda aquí:
METADATA_FILE = os.path.join(DECRYPTED_FOLDER, "metadata.json")

# --- Configuración y Carga de Claves ---
# Nota: En una aplicación real, las llaves públicas del cliente se cargarían desde una base de datos o certificado.
CLIENT_KEYS = {
    "cliente1@corporacion.com": "llave_publica_cliente1.pem", 
    "cliente2@corporacion.com": "llave_publica_cliente2.pem", 
    "cliente_x@corporacion.com": "llave_publica_cliente_X.pem",
}

SERVER_PRIVATE_KEY = None
try:
    # Cargar la llave privada del servidor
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
    if email not in CLIENT_KEYS:
        return False, "Email de cliente no reconocido o clave pública faltante."
        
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
    if not SERVER_PRIVATE_KEY:
        raise Exception("Clave privada del servidor no disponible.")
        
    # Desencriptar la clave simétrica (AES Key) con la llave privada RSA del servidor
    key = SERVER_PRIVATE_KEY.decrypt(
        clave_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Desencriptar el archivo con la clave simétrica (AES)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    
    archivo_desencriptado = decryptor.update(archivo_cifrado) + decryptor.finalize()
    return archivo_desencriptado

# --- Endpoints de la API REST ---

## 1. POST /api/archivo: Recibe y GUARDA el archivo cifrado.
@app.route('/api/archivo', methods=['POST'])
def recibir_archivo():
    """Endpoint para recibir el archivo cifrado, verificar la firma y guardarlo en ENCRYPTED_FOLDER."""
    data = request.json
    
    email = data.get('email')
    nombre_archivo = data.get('nombre_archivo', 'archivo_desconocido')
    
    try:
        # Decodificación de Base64 para verificación y guardado
        archivo_cifrado_b64 = data['archivo_cifrado']
        firma = data['firma']
        
        archivo_cifrado_bytes = base64.b64decode(archivo_cifrado_b64)
        firma_bytes = base64.b64decode(firma)
    except:
        return jsonify({"error": "Datos en Base64 malformados o incompletos."}), 400

    # 1. Verificar firma (Autenticidad)
    verificado, mensaje_verif = verificar_firma(email, archivo_cifrado_bytes, firma_bytes)
    if not verificado:
        print(f"ERROR DE SEGURIDAD: {mensaje_verif} para el cliente {email}")
        return jsonify({"status": "rechazado", "motivo": mensaje_verif}), 403
    
    # 2. Guardar el archivo CIFRADO y su metadata de descifrado
    unique_id = datetime.now().strftime("%Y%m%d%H%M%S%f")
    file_prefix = f"{unique_id}_{email.split('@')[0]}"
    # El archivo cifrado binario se guarda con extensión .enc
    encrypted_filepath = os.path.join(ENCRYPTED_FOLDER, f"{file_prefix}_{nombre_archivo}.enc")
    
    # Payload que contiene la información para el descifrado
    decryption_payload = {
        "email": email,
        "nombre_original": nombre_archivo,
        "clave_cifrada": data['clave_cifrada'],
        "iv": data['iv'],
        "firma": data['firma'],
        "timestamp_recepcion": datetime.now().isoformat(),
        # Campo para asegurar que solo se procese una vez
        "procesado": False 
    }

    # Guardar archivo CIFRADO (contenido binario) en la carpeta encriptado
    with open(encrypted_filepath, 'wb') as f:
        f.write(archivo_cifrado_bytes)
    
    # Guardar metadata (en un archivo lateral JSON)
    metadata_path = os.path.join(ENCRYPTED_FOLDER, f"{file_prefix}_{nombre_archivo}_metadata.json")
    with open(metadata_path, 'w') as f:
        json.dump(decryption_payload, f, indent=4)
    
    print(f"ÉXITO: Archivo cifrado guardado en: {encrypted_filepath}")
    return jsonify({"status": "ok", "mensaje": f"Archivo cifrado y firmado guardado, pendiente de procesamiento."}), 200

## 2. GET /api/archivos/procesar: Procesa (Desencripta) los archivos cifrados.
@app.route('/api/archivos/procesar', methods=['GET'])
def procesar_archivos_cifrados():
    """Busca archivos cifrados PENDIENTES, los desencripta, los guarda y retorna la lista."""
    processed_count = 0
    # Cargar la metadata actual de archivos DESENCRIPTADOS
    metadata_list = load_metadata() 
    
    # Crear un set de nombres guardados ya procesados para evitar duplicados en DECRYPTED_FOLDER
    processed_decrypted_filenames = {item['nombre_guardado'] for item in metadata_list} 

    # Iterar sobre todos los archivos en la carpeta ENCRYPTED_FOLDER
    for filename in os.listdir(ENCRYPTED_FOLDER):
        if filename.endswith(".enc"):
            encrypted_filepath = os.path.join(ENCRYPTED_FOLDER, filename)
            
            # Intentar deducir el nombre del archivo de metadata asociado
            # Asume el patrón: unique_id_cliente_nombrearchivo.ext.enc
            base_name_enc = filename.replace('.enc', '') 
            metadata_filename = f"{base_name_enc}_metadata.json"
            metadata_path = os.path.join(ENCRYPTED_FOLDER, metadata_filename)

            if not os.path.exists(metadata_path):
                print(f"ERROR: Metadata no encontrada para {filename}. Archivo omitido.")
                continue

            try:
                # Cargar el payload
                with open(metadata_path, 'r') as f:
                    payload = json.load(f)

                # --- CONTROL DE PROCESAMIENTO ÚNICO ---
                if payload.get('procesado') == True:
                    continue # Salta este archivo si ya fue procesado
                # --- FIN CONTROL DE PROCESAMIENTO ÚNICO ---

                decrypted_filename = payload['nombre_original']
                
                # Generar el nombre de archivo único para la carpeta desencriptado
                # Usamos el prefijo único (timestamp_cliente)
                parts = base_name_enc.split('_', 2)
                file_prefix = f"{parts[0]}_{parts[1]}" if len(parts) >= 2 else base_name_enc # e.g., '20250928..._cliente1'
                unique_decrypted_filename = f"{file_prefix}_{decrypted_filename}"


                # Verificación de integridad secundaria (por si se perdieron las listas)
                if unique_decrypted_filename in processed_decrypted_filenames:
                     print(f"Advertencia: El archivo desencriptado '{unique_decrypted_filename}' ya existe. Marcando cifrado como procesado.")
                     # Si ya existe el desencriptado, marcamos el cifrado como procesado y continuamos
                     payload['procesado'] = True
                     with open(metadata_path, 'w') as f:
                        json.dump(payload, f, indent=4)
                     continue


                # Cargar el contenido cifrado
                with open(encrypted_filepath, 'rb') as f:
                    archivo_cifrado_bytes = f.read()

                # Desencriptado Híbrido
                archivo_desencriptado = desencriptar_archivo_hibrido(
                    base64.b64decode(payload['clave_cifrada']), 
                    base64.b64decode(payload['iv']), 
                    archivo_cifrado_bytes
                )
                
                # 2. Guardar el archivo DESENCRIPTADO
                decrypted_filepath = os.path.join(DECRYPTED_FOLDER, unique_decrypted_filename)
                
                with open(decrypted_filepath, 'wb') as f:
                    f.write(archivo_desencriptado)
                
                # 3. Actualizar metadata para el visor
                new_entry = {
                    "id": len(metadata_list),
                    "email": payload['email'],
                    "nombre_guardado": unique_decrypted_filename,
                    "nombre_original": payload['nombre_original'],
                    "tamano_bytes": len(archivo_desencriptado),
                    "timestamp": datetime.now().isoformat(),
                    # Aseguramos que la vista previa sea legible si el contenido es de texto
                    "preview": archivo_desencriptado[:50].decode('utf-8', errors='ignore') + "..." 
                }
                metadata_list.append(new_entry)
                processed_count += 1

                # 4. --- MARCAR COMO PROCESADO (Persistencia del estado) ---
                payload['procesado'] = True
                payload['timestamp_procesado'] = datetime.now().isoformat()
                with open(metadata_path, 'w') as f:
                    json.dump(payload, f, indent=4)
                # --- FIN MARCAR COMO PROCESADO ---
                
                # Los archivos cifrados y su metadata (ahora marcados como procesados)
                # PERMANECEN en ENCRYPTED_FOLDER.

            except Exception as e:
                print(f"ERROR al procesar {filename}: {e}")
                # El archivo cifrado permanece en 'encriptado' si falla el descifrado

    save_metadata(metadata_list)
    print(f"Procesamiento finalizado. {processed_count} nuevos archivos desencriptados.")
    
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
        # Usamos send_file para enviar el archivo directamente
        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename.split('_', 2)[-1], # Envía el nombre original (sin timestamp/email)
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
