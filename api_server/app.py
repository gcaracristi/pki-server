from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/v1/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'POST':
        data = request.get_json()
        print(f"Dati ricevuti nel JSON: {data}")
        return jsonify({"status": "success", "message": "Dati inoltrati correttamente da Nginx a Python sul server reale"}), 200
    else:
        return jsonify({"status": "success", "message": "Nginx funziona! Mandami una POST col client C++"}), 200

if __name__ == '__main__':
    # Flask rimane in ascolto in locale sulla porta 5000, ci pensa Nginx a esporlo fuori
    app.run(host='127.0.0.1', port=5000)
