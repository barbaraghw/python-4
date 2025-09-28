import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import requests
import json
from datetime import datetime
import os

class ServerViewerGUI:
    def __init__(self, master):
        self.master = master
        master.title("Panel de Control del Servidor - Archivos Desencriptados")
        master.geometry("750x450")
        
        self.SERVER_URL = 'http://127.0.0.1:5000'

        # --- Controles ---
        self.status_label = ttk.Label(master, text="Presiona 'Procesar y Refrescar' para desencriptar archivos.", foreground="blue")
        self.status_label.pack(pady=5)
        
        # El botón ahora procesa y lista
        self.refresh_button = ttk.Button(master, text="Procesar y Refrescar Lista", command=self.fetch_archivos)
        self.refresh_button.pack(pady=10)

        # --- Tabla (Treeview) para mostrar los archivos ---
        columns = ('id', 'email', 'nombre_original', 'tamano', 'preview') 
        self.tree = ttk.Treeview(master, columns=columns, show='headings')
        
        self.tree.heading('id', text='ID')
        self.tree.heading('email', text='Email Cliente')
        self.tree.heading('nombre_original', text='Nombre Guardado (Único)') # Título actualizado para reflejar el contenido
        self.tree.heading('tamano', text='Tamaño (Bytes)')
        self.tree.heading('preview', text='Preview Contenido')

        self.tree.column('id', width=40, anchor=tk.CENTER) 
        self.tree.column('email', width=120, anchor=tk.W)
        self.tree.column('nombre_original', width=180, anchor=tk.W)
        self.tree.column('tamano', width=100, anchor=tk.CENTER)
        self.tree.column('preview', width=200, anchor=tk.W)

        self.tree.pack(padx=10, pady=10, fill=tk.BOTH, expand=True)
        
        vsb = ttk.Scrollbar(master, orient="vertical", command=self.tree.yview)
        vsb.pack(side='right', fill='y')
        self.tree.configure(yscrollcommand=vsb.set)
        
        self.tree.bind('<Double-1>', self.abrir_descarga_archivo) 
        
        # Cargamos solo la lista (sin procesar) al inicio
        self.list_only_archivos() 

    def list_only_archivos(self):
        """Consulta la metadata de archivos YA procesados (desencriptados)."""
        self.status_label.config(text="Cargando lista de archivos desencriptados...", foreground="blue")
        self._clear_tree()
        
        try:
            # Llama al endpoint de procesamiento para que desencripte lo que haya pendiente
            response = requests.get(f'{self.SERVER_URL}/api/archivos/procesar')
            response.raise_for_status() 
            
            archivos = response.json()
            self._update_tree(archivos)

        except requests.exceptions.ConnectionError:
            self.status_label.config(text="ERROR: Servidor Flask no encontrado. Inicia server.py.", foreground="red")
        except Exception as e:
            self.status_label.config(text=f"ERROR inesperado: {e}", foreground="red")

    def fetch_archivos(self):
        """Llama al endpoint que PROCESA y luego lista."""
        self.status_label.config(text="PROCESANDO (Desencriptando) archivos pendientes...", foreground="orange")
        self._clear_tree()
        
        try:
            # Llama al endpoint de procesamiento para que desencripte lo que haya pendiente
            response = requests.get(f'{self.SERVER_URL}/api/archivos/procesar')
            response.raise_for_status() 
            
            archivos = response.json()
            self._update_tree(archivos)

            if not archivos:
                self.status_label.config(text=f"Lista actualizada ({datetime.now().strftime('%H:%M:%S')}): No hay archivos desencriptados.", foreground="blue")
            else:
                 self.status_label.config(text=f"Procesamiento completo. {len(archivos)} archivos desencriptados. DOBLE CLIC para descargar.", foreground="green")


        except requests.exceptions.ConnectionError:
            self.status_label.config(text="ERROR: No se pudo conectar con el servidor. Inicia server.py.", foreground="red")
        except Exception as e:
            self.status_label.config(text=f"ERROR inesperado: {e}", foreground="red")

    def _clear_tree(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

    def _update_tree(self, archivos):
        """ACTUALIZACIÓN CRÍTICA: Ahora usa 'nombre_guardado' (el nombre único) para la columna de archivos (índice 2)."""
        for archivo in archivos:
            self.tree.insert('', tk.END, values=(
                archivo.get('id', -1),
                archivo.get('email', 'N/A'),
                archivo.get('nombre_guardado', 'N/A'), # <-- CORREGIDO: Usar el nombre ÚNICO guardado en disco
                archivo.get('tamano_bytes', 0),
                archivo.get('preview', 'Sin preview')
            ))


    def abrir_descarga_archivo(self, event):
        """Maneja el doble clic. Abre una ventana para la descarga."""
        selected_item = self.tree.focus()
        if not selected_item:
            return

        values = self.tree.item(selected_item, 'values')
        if not values or len(values) < 5: return

        # nombre_original (que ahora es el nombre único, e.g., 2025..._objetivos.docx)
        nombre_original_completo = values[2] 
        # nombre_guardado (se extrae el nombre limpio para mostrarlo en el diálogo)
        nombre_guardado_display = nombre_original_completo.split('_', 2)[-1] 

        # 1. Crear ventana emergente
        contenido_window = tk.Toplevel(self.master)
        contenido_window.title(f"Descarga: {nombre_guardado_display}")
        contenido_window.geometry("450x200")
        
        ttk.Label(contenido_window, text=f"Archivo Desencriptado: {nombre_guardado_display}", font=('Helvetica', 12, 'bold')).pack(pady=20)
        
        # Botón de Descarga
        download_button = ttk.Button(
            contenido_window, 
            text=f"Descargar archivo '{nombre_guardado_display}'", 
            command=lambda: self.descargar_archivo(nombre_original_completo, nombre_guardado_display, contenido_window)
        )
        download_button.pack(pady=10)

    def descargar_archivo(self, nombre_guardado_servidor, nombre_original_cliente, window):
        """Realiza la petición al endpoint de descarga y guarda el archivo."""
        
        # Abrir diálogo para seleccionar dónde guardar el archivo
        save_path = filedialog.asksaveasfilename(
            defaultextension=os.path.splitext(nombre_original_cliente)[1],
            initialfile=nombre_original_cliente,
            filetypes=[(f"Archivos {os.path.splitext(nombre_original_cliente)[1].upper()}", f"*{os.path.splitext(nombre_original_cliente)[1]}"), ("Todos los Archivos", "*.*")]
        )
        
        if not save_path:
            return

        # Ahora nombre_guardado_servidor es el nombre único (e.g., 2025..._objetivos.docx)
        download_url = f'{self.SERVER_URL}/api/descargar/{nombre_guardado_servidor}'
        
        try:
            with requests.get(download_url, stream=True) as r:
                r.raise_for_status()
                
                with open(save_path, 'wb') as f:
                    for chunk in r.iter_content(chunk_size=8192):
                        f.write(chunk)
                
                window.destroy()
                messagebox.showinfo("Descarga Exitosa", f"Archivo desencriptado guardado como:\n{save_path}")
                
        except requests.exceptions.HTTPError as e:
            messagebox.showerror("Error de Descarga", f"Fallo al descargar (HTTP Error): {e}")
        except requests.exceptions.ConnectionError:
            messagebox.showerror("Error de Conexión", "No se pudo conectar con el servidor Flask.")
        except Exception as e:
            messagebox.showerror("Error", f"Error inesperado al guardar el archivo: {e}")


if __name__ == '__main__':
    root = tk.Tk()
    app = ServerViewerGUI(root)
    root.mainloop()
