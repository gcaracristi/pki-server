import os
from flask import Flask, request, jsonify

app = Flask(__name__)

UPLOAD_FOLDER = os.path.expanduser('~/api_server/uploaded_crls')
os.makedirs(UPLOAD_FOLDER, exist_ok=True, mode=0o755)

@app.route('/api/v1/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'POST':
        # 1. Controlla SOLO se il file è presente nel pacchetto
        if 'crl_file' not in request.files:
            return jsonify({
                "status": "error", 
                "message": "CLIENT ERROR: Mancano i dati del file nel pacchetto."
            }), 400

        file = request.files['crl_file']

        if file.filename == '':
            return jsonify({"status": "error", "message": "Nome file vuoto"}), 400

        # 2. Salvataggio del file
        file_path = os.path.join(UPLOAD_FOLDER, file.filename)
        file.save(file_path)

        # 3. Log semplificato
        print(f"-> File ricevuto con successo: {file.filename}")
        print(f"-> Salvato in: {file_path}")
        print(f"-> Dimensione: {os.path.getsize(file_path)} byte")

        return jsonify({
            "status": "success", 
            "message": f"File {file.filename} ricevuto e salvato correttamente!"
        }), 200

    else:
        return jsonify({"status": "success", "message": "Server pronto a ricevere il file!"}), 200

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)
