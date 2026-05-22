from sqlalchemy import text
from database.connection import engine
import bcrypt
from datetime import datetime, timedelta

def hash_senha(senha_texto):
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(senha_texto.encode('utf-8'), salt).decode('utf-8')

def verificar_senha(senha_texto, senha_hash):
    return bcrypt.checkpw(senha_texto.encode('utf-8'), senha_hash.encode('utf-8'))

def cadastrar_usuario(nome, email, senha_texto, papel='cliente'):
    with engine.connect() as conn:
        resultado = conn.execute(
            text("SELECT id FROM usuarios WHERE email = :email"),
            {"email": email}
        )
        if resultado.fetchone():
            return {"sucesso": False, "erro": "E-mail já cadastrado"}
        
        senha_hash = hash_senha(senha_texto)
        
        conn.execute(
            text("""
                INSERT INTO usuarios (nome, email, senha_hash, papel)
                VALUES (:nome, :email, :senha_hash, :papel)
            """),
            {"nome": nome, "email": email, "senha_hash": senha_hash, "papel": papel}
        )
        conn.commit()
        
        return {"sucesso": True, "mensagem": "Usuário cadastrado com sucesso"}

def registrar_log(usuario_id, ip, sucesso, mensagem_erro=None):
    with engine.connect() as conn:
        conn.execute(
            text("""
                INSERT INTO logs_acesso (usuario_id, ip, sucesso, mensagem_erro)
                VALUES (:usuario_id, :ip, :sucesso, :mensagem_erro)
            """),
            {"usuario_id": usuario_id, "ip": ip, "sucesso": sucesso, "mensagem_erro": mensagem_erro}
        )
        conn.commit()

def verificar_bloqueio(email, ip):
    with engine.connect() as conn:
        resultado = conn.execute(
            text("""
                SELECT bloqueado_ate FROM bloqueios_ip 
                WHERE ip = :ip AND bloqueado_ate > NOW()
            """),
            {"ip": ip}
        )
        bloqueio_ip = resultado.fetchone()
        if bloqueio_ip:
            return {"bloqueado": True, "motivo": "IP bloqueado", "ate": bloqueio_ip[0]}
        
        resultado = conn.execute(
            text("""
                SELECT bloqueado_ate FROM usuarios 
                WHERE email = :email AND bloqueado_ate > NOW()
            """),
            {"email": email}
        )
        bloqueio_user = resultado.fetchone()
        if bloqueio_user:
            return {"bloqueado": True, "motivo": "Usuário bloqueado", "ate": bloqueio_user[0]}
        
        return {"bloqueado": False}

def login(email, senha_texto, ip):
    bloqueio = verificar_bloqueio(email, ip)
    if bloqueio["bloqueado"]:
        registrar_log(None, ip, False, f"Tentativa bloqueada: {bloqueio['motivo']}")
        return {"sucesso": False, "erro": f"Conta bloqueada até {bloqueio['ate']}"}
    
    with engine.connect() as conn:
        resultado = conn.execute(
            text("SELECT id, nome, email, senha_hash, tentativas_falhas, papel FROM usuarios WHERE email = :email"),
            {"email": email}
        )
        usuario = resultado.fetchone()
        
        if not usuario:
            registrar_log(None, ip, False, "E-mail não encontrado")
            return {"sucesso": False, "erro": "E-mail ou senha inválidos"}
        
        if not verificar_senha(senha_texto, usuario[3]):
            novas_tentativas = usuario[4] + 1
            if novas_tentativas >= 5:
                bloqueio_ate = datetime.now() + timedelta(minutes=15)
                conn.execute(
                    text("UPDATE usuarios SET tentativas_falhas = :tentativas, bloqueado_ate = :bloqueio WHERE id = :id"),
                    {"tentativas": novas_tentativas, "bloqueio": bloqueio_ate, "id": usuario[0]}
                )
            else:
                conn.execute(
                    text("UPDATE usuarios SET tentativas_falhas = :tentativas WHERE id = :id"),
                    {"tentativas": novas_tentativas, "id": usuario[0]}
                )
            conn.commit()
            registrar_log(usuario[0], ip, False, f"Senha incorreta (tentativa {novas_tentativas}/5)")
            return {"sucesso": False, "erro": "E-mail ou senha inválidos"}
        
        conn.execute(
            text("UPDATE usuarios SET tentativas_falhas = 0, bloqueado_ate = NULL WHERE id = :id"),
            {"id": usuario[0]}
        )
        conn.commit()
        registrar_log(usuario[0], ip, True, None)
        
        return {
            "sucesso": True,
            "usuario": {
                "id": usuario[0],
                "nome": usuario[1],
                "email": usuario[2],
                "papel": usuario[5]
            }
        }