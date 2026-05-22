import os
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv
from models.user import cadastrar_usuario, login

load_dotenv()

app = Flask(__name__)
CORS(app)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY')

@app.route('/ping', methods=['GET'])
def ping():
    return jsonify({'pong': True, 'servidor': 'rodando'})

@app.route('/cadastrar', methods=['POST'])
def rota_cadastrar():
    try:
        dados = request.get_json()
        
        if not dados.get('nome'):
            return jsonify({'erro': 'Nome é obrigatório'}), 400
        if not dados.get('email'):
            return jsonify({'erro': 'E-mail é obrigatório'}), 400
        if not dados.get('senha'):
            return jsonify({'erro': 'Senha é obrigatória'}), 400
        if len(dados['senha']) < 6:
            return jsonify({'erro': 'Senha deve ter no mínimo 6 caracteres'}), 400
        
        resultado = cadastrar_usuario(
            nome=dados['nome'],
            email=dados['email'],
            senha_texto=dados['senha'],
            papel=dados.get('papel', 'cliente')
        )
        
        if resultado['sucesso']:
            return jsonify(resultado), 201
        else:
            return jsonify(resultado), 400
            
    except Exception as e:
        return jsonify({'erro': f'Erro interno: {str(e)}'}), 500

@app.route('/login', methods=['POST'])
def rota_login():
    try:
        dados = request.get_json()
        
        if not dados.get('email'):
            return jsonify({'erro': 'E-mail é obrigatório'}), 400
        if not dados.get('senha'):
            return jsonify({'erro': 'Senha é obrigatória'}), 400
        
        ip = request.remote_addr
        resultado = login(email=dados['email'], senha_texto=dados['senha'], ip=ip)
        
        if resultado['sucesso']:
            return jsonify(resultado), 200
        else:
            return jsonify(resultado), 401
            
    except Exception as e:
        return jsonify({'erro': f'Erro interno: {str(e)}'}), 500

if __name__ == '__main__':
    porta = int(os.getenv('PORT', 5000))
    app.run(host='0.0.0.0', port=porta, debug=True)