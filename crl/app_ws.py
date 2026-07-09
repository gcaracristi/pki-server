import os
import pty
import subprocess
import threading
import select
import time
from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
# Forziamo la modalità threading standard
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

SCRIPT_PATH = os.path.expanduser('~/crl/certificate_automator.sh')
current_master_fd = None

@socketio.on('connect')
def handle_connect():
    print("[SERVER] Client connesso con successo!")

@socketio.on('start_pki')
def handle_start_pki(data=None):
    global current_master_fd
    print(f"[SERVER] Ricevuto start_pki! Controllo percorso: {SCRIPT_PATH}")
    
    if not os.path.exists(SCRIPT_PATH):
        print(f"[ERRORE] Lo script NON esiste in {SCRIPT_PATH}!")
        socketio.emit('server_output', {'data': "[ERRORE] Script non trovato sul server.\n"})
        return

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
        return

    # Logica di lettura sicura non bloccante
    def read_from_script(fd, proc):
        print("[SERVER] Thread di lettura PTY avviato.")
        while proc.poll() is None:
            try:
                # Controlla se ci sono caratteri pronti nella PTY (timeout di 0.1s)
                # Impedisce ad os.read di congelare il server se lo script è fermo ad aspettare
                r, _, _ = select.select([fd], [], [], 0.1)
                if fd in r:
                    binary_data = os.read(fd, 1024) # Leggiamo a blocchi per efficienza
                    if binary_data:
                        text_data = binary_data.decode('utf-8', errors='ignore')
                        socketio.emit('server_output', {'data': text_data})
            except OSError:
                break
            time.sleep(0.01) # Rilascia la CPU per far respirare il socket
            
        try:
            #controllo rapido (timeout 0.05s) per i residui rimasti post-mortem
            r, _, _ = select.select([fd], [], [], 0.05)
            if fd in r:
                binary_data = os.read(fd, 4096)
                if binary_data:
                    text_data = binary_data.decode('utf-8', errors='ignore')
                    socketio.emit('server_output', {'data': text_data})
        except OSError:
            pass
        # =====================================================================
            
        print("[SERVER] Lo script Bash ha terminato l'esecuzione.")
        socketio.emit('server_output', {'data': "\n[SERVER] Script terminato.\n"})
        try:
            os.close(fd)
        except:
            pass

    threading.Thread(target=read_from_script, args=(master_fd, process), daemon=True).start()

@socketio.on('client_input')
def handle_client_input(json_data):
    global current_master_fd
    input_text = json_data.get('text', '')
    if current_master_fd:
        try:
            os.write(current_master_fd, input_text.encode('utf-8'))
        except OSError:
            print("[SERVER] Errore di scrittura sulla PTY.")

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5001, debug=True)