import os
import pty
import subprocess
import threading
from flask import Flask
from flask_socketio import SocketIO

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*")

SCRIPT_PATH = os.path.expanduser('~/crl/certificate_automator.sh')
current_master_fd = None

@socketio.on('connect')
def handle_connect():
    print("[SERVER] Client connesso!")

@socketio.on('start_pki')
def handle_start_pki(data=None):
    global current_master_fd
    print("[SERVER] Avvio dello script PKI in pty...")
    
    master_fd, slave_fd = pty.openpty()
    
    process = subprocess.Popen(
        [SCRIPT_PATH],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        text=True,
        bufsize=0, # Rende l'output non-bufferizzato (istantaneo)
        cwd=os.path.expanduser('~/crl')
    )
    
    os.close(slave_fd)
    current_master_fd = master_fd

    def read_from_script(fd, proc):
        while proc.poll() is None:
            try:
                # Legge anche un singolo byte appena è disponibile
                binary_data = os.read(fd, 1)
                if binary_data:
                    text_data = binary_data.decode('utf-8', errors='ignore')
                    # Spedisce subito il carattere al client
                    socketio.emit('server_output', {'data': text_data})
            except OSError:
                break
        socketio.emit('server_output', {'data': "\n[SERVER] Script terminato.\n"})
        os.close(fd)

    threading.Thread(target=read_from_script, args=(master_fd, process), daemon=True).start()

@socketio.on('client_input')
def handle_client_input(json_data):
    global current_master_fd
    input_text = json_data.get('text', '')
    if current_master_fd:
        try:
            os.write(current_master_fd, input_text.encode('utf-8'))
        except OSError:
            print("[SERVER] Errore di scrittura sulla pty.")

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5001, debug=True)