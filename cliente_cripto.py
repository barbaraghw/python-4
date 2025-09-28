import requests
import base64
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# --- Lógica de Cifrado Híbrido y Firma ---
def encriptar_y_firmar_archivo(filepath, server_pub_key_name, client_priv_key_name):
    """Realiza el cifrado híbrido y la firma digital."""
    
    server_pub_key_path = f"llave_publica_{server_pub_key_name}.pem"
    client_priv_key_path = f"llave_privada_{client_priv_key_name}.pem"
    
    try:
        with open(server_pub_key_path, "rb") as key_file:
            server_public_key = serialization.load_pem_public_key(key_file.read())
        with open(client_priv_key_path, "rb") as key_file:
            client_private_key = serialization.load_pem_private_key(key_file.read(), password=None)
    except FileNotFoundError as e:
        return None, None, None, None, f"Error de llave: {e}"

    key = os.urandom(32)
    iv = os.urandom(16)
    
    try:
        cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        with open(filepath, 'rb') as f:
            plaintext = f.read()

        archivo_cifrado = encryptor.update(plaintext) + encryptor.finalize()
        
        clave_simetrica_cifrada = server_public_key.encrypt(
            key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )

        firma = client_private_key.sign(
            archivo_cifrado,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        
        return clave_simetrica_cifrada, iv, archivo_cifrado, firma, None
    except Exception as e:
        return None, None, None, None, f"Error en cifrado/firma: {e}"


# --- Lógica de la Interfaz Gráfica (Tkinter) ---

class ClienteGUI:
    def __init__(self, master):
        self.master = master
        master.title("Cliente Cifrado Híbrido y Firma Digital")
        master.geometry("500x300")
        
        self.filepath = ""
        self.SERVER_URL = 'http://127.0.0.1:5000'
        
        style = ttk.Style()
        style.configure("TButton", padding=6, relief="flat", background="#ccc")

        # Controles
        ttk.Label(master, text="Email del Cliente:").grid(row=0, column=0, padx=10, pady=5, sticky="w")
        self.email_entry = ttk.Entry(master, width=40)
        self.email_entry.grid(row=0, column=1, padx=10, pady=5, sticky="we")
        self.email_entry.insert(0, "cliente1@corporacion.com") # Valor por defecto
        
        ttk.Label(master, text="Ruta del Archivo:").grid(row=1, column=0, padx=10, pady=5, sticky="w")
        self.file_label = ttk.Label(master, text="Ningún archivo seleccionado...", width=40, anchor="w")
        self.file_label.grid(row=1, column=1, padx=10, pady=5, sticky="we")
        
        self.select_button = ttk.Button(master, text="Seleccionar DOCX/PDF", command=self.seleccionar_archivo)
        self.select_button.grid(row=2, column=0, columnspan=2, padx=10, pady=10)
        
        self.send_button = ttk.Button(master, text="Enviar Archivo Cifrado", command=self.enviar_archivo, style="TButton")
        self.send_button.grid(row=3, column=0, columnspan=2, padx=10, pady=10)
        
        self.status_label = ttk.Label(master, text="Listo.", foreground="blue", wraplength=480)
        self.status_label.grid(row=4, column=0, columnspan=2, padx=10, pady=10, sticky="w")
        
        master.grid_columnconfigure(1, weight=1)

    def seleccionar_archivo(self):
        self.filepath = filedialog.askopenfilename(
            defaultextension=".docx",
            filetypes=[("Documentos Word", "*.docx"), ("Archivos PDF", "*.pdf"), ("Todos los Archivos", "*.*")]
        )
        if self.filepath:
            self.file_label.config(text=os.path.basename(self.filepath))
            self.status_label.config(text=f"Archivo '{os.path.basename(self.filepath)}' listo para cifrar.", foreground="green")

    def enviar_archivo(self):
        email = self.email_entry.get().strip()
        
        if not email or "@" not in email:
            messagebox.showerror("Error", "Por favor, ingresa un email válido.")
            return

        if not self.filepath or not os.path.exists(self.filepath):
            messagebox.showerror("Error", "Por favor, selecciona un archivo DOCX o PDF primero.")
            return

        self.status_label.config(text="Cifrando, firmando y enviando...", foreground="orange")
        self.master.update() 

        cliente_llave_nombre = email.split('@')[0].replace('.', '_')
        
        # --- CIFRADO Y FIRMA ---
        cifrado_key, iv, archivo_cifrado, firma, error_cripto = encriptar_y_firmar_archivo(
            self.filepath,
            "servidor", 
            cliente_llave_nombre
        )
        
        if error_cripto:
            messagebox.showerror("Error de Criptografía", f"Fallo al cifrar/firmar: {error_cripto}.")
            self.status_label.config(text="Fallo en la preparación de datos.", foreground="red")
            return

        # --- PREPARACIÓN Y ENVÍO HTTP ---
        payload = {
            "email": email,
            "nombre_archivo": os.path.basename(self.filepath),
            "clave_cifrada": base64.b64encode(cifrado_key).decode('utf-8'),
            "iv": base64.b64encode(iv).decode('utf-8'),
            "archivo_cifrado": base64.b64encode(archivo_cifrado).decode('utf-8'),
            "firma": base64.b64encode(firma).decode('utf-8')
        }

        try:
            response = requests.post(f'{self.SERVER_URL}/api/archivo', json=payload)
            
            if response.status_code == 200:
                self.status_label.config(text="ÉXITO: Archivo enviado y guardado como cifrado.", foreground="green")
                messagebox.showinfo("Éxito", "Archivo enviado y guardado correctamente por el servidor.")
            else:
                respuesta_json = response.json()
                error_msg = respuesta_json.get('motivo', f"Error {response.status_code}")
                self.status_label.config(text=f"FALLO: {error_msg}", foreground="red")
                messagebox.showerror("Error de Servidor", f"El servidor rechazó el archivo.\nMotivo: {error_msg}")
            
        except requests.exceptions.ConnectionError:
            self.status_label.config(text="ERROR: No se pudo conectar con el servidor.", foreground="red")
            messagebox.showerror("Error de Conexión", f"Asegúrate de que el servidor Flask esté corriendo en {self.SERVER_URL}.")
        except Exception as e:
            self.status_label.config(text="ERROR inesperado.", foreground="red")
            messagebox.showerror("Error", f"Ocurrió un error inesperado: {e}")

# --- Ejecución de la GUI ---
if __name__ == '__main__':
    root = tk.Tk()
    app = ClienteGUI(root)
    root.mainloop()