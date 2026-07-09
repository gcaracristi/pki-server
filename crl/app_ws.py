import os
import pty
import subprocess
import threading
import select
import time
from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

SCRIPT_PATH = os.path.expanduser('~/crl/certificate_automator.sh')
current_master_fd = None
should_restart = True  # Flag per controllare se dobbiamo riavviare lo script

@socketio.on('connect')
def handle_connect():
    print("[SERVER] Client connesso con successo!")

def run_script_loop(sid_context=None):
    global current_master_fd, should_restart
    
    # Questo ciclo tiene in vita la comunicazione riavviando lo script 
    # finché l'utente non decide di uscire (digitando 26)
    while should_restart:
        try:
            master_fd, slave_fd = pty.openpty()
            process = subprocess.Popen(
                [SCRIPT_PATH],
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                text=True,
                bufsize=0,
                cwd=os.path.expanduser('~/crl')
            )
            os.close(slave_fd)
            current_master_fd = master_fd
            print(f"[SERVER] Processo PTY avviato con PID: {process.pid}")
        except Exception as e:
            print(f"[ERRORE LANCIANDO SCRIPT]: {e}")
            break

        print("[SERVER] Instanziato ciclo di lettura per la sessione PTY.")
        
        # Lettura asincrona guidata dagli eventi del singolo processo attivo
        while True:
            try:
                r, _, _ = select.select([master_fd], [], [])
                if master_fd in r:
                    binary_data = os.read(master_fd, 1024)
                    if not binary_data:
                        break
                    text_data = binary_data.decode('utf-8', errors='ignore')
                    socketio.emit('server_output', {'data': text_data})
            except OSError:
                break

        # Svuotamento rapido finale del buffer post-mortem
        try:
            r, _, _ = select.select([master_fd], [], [], 0.01)
            if master_fd in r:
                binary_data = os.read(master_fd, 4096)
                if binary_data:
                    text_data = binary_data.decode('utf-8', errors='ignore')
                    socketio.emit('server_output', {'data': text_data})
        except OSError:
            pass

        try:
            os.close(master_fd)
        except:
            pass

        # Se l'utente ha premuto 26, should_restart diventerà False e il ciclo while esterno si interromperà
        if not should_restart:
            break
            

    print("[SERVER] Lo script Bash e il ciclo di riavvio sono terminati definitivamente.")
    socketio.emit('server_output', {'data': "\n[SERVER] Sessione terminata.\n"})
    current_master_fd = None

@socketio.on('start_pki')
def handle_start_pki(data=None):
    global should_restart
    print(f"[SERVER] Ricevuto start_pki! Controllo percorso: {SCRIPT_PATH}")
    
    if not os.path.exists(SCRIPT_PATH):
        print(f"[ERRORE] Lo script NON esiste in {SCRIPT_PATH}!")
        socketio.emit('server_output', {'data': "[ERRORE] Script non trovato sul server.\n"})
        return

    should_restart = True  # Resettiamo lo stato ad ogni nuova sessione
    threading.Thread(target=run_script_loop, daemon=True).start()

@socketio.on('client_input')
def handle_client_input(json_data):
    global current_master_fd, should_restart
    input_text = json_data.get('text', '')
    
    # CORREZIONE CHIRURGICA: Se l'utente digita 26 (con o senza newline), diciamo a Python di NON riavviare lo script
    cleaned_input = input_text.strip()
    if cleaned_input == "26":
        print("[SERVER] Intercettato comando di uscita (26). Disattivo il riavvio automatico.")
        should_restart = False

    if current_master_fd:
        try:
            os.write(current_master_fd, input_text.encode('utf-8'))
        except OSError:
            print("[SERVER] Errore di scrittura sulla PTY.")

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5001, debug=True)