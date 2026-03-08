from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sqlite3
import secrets
import hashlib
from datetime import datetime

DB_FILE = "datos.db"
MAX_BODY_BYTES = 10240

def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return f"{salt}${digest}"

def verificar_password(password, guardado):
    try:
        salt, digest = guardado.split("$", 1)
        nuevo = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
        return secrets.compare_digest(nuevo, digest)
    except:
        return False

def generar_identificacion():
    return secrets.token_hex(4).upper()

def generar_token():
    return secrets.token_hex(32)

def iniciar_bd():
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            identificacion TEXT NOT NULL UNIQUE,
            token TEXT NOT NULL UNIQUE
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS cartas (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            titulo TEXT NOT NULL,
            contenido TEXT NOT NULL,
            fecha TEXT NOT NULL,
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
        )
    """)

    con.commit()
    con.close()

def obtener_conexion():
    con = sqlite3.connect(DB_FILE)
    con.row_factory = sqlite3.Row
    return con

def token_desde_header(handler):
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return None

def usuario_por_token(token):
    con = obtener_conexion()
    cur = con.cursor()
    cur.execute(
        "SELECT id, nombre, identificacion FROM usuarios WHERE token = ?",
        (token,)
    )
    fila = cur.fetchone()
    con.close()

    if fila:
        return {
            "id": fila["id"],
            "nombre": fila["nombre"],
            "identificacion": fila["identificacion"]
        }
    return None

class MiServidor(BaseHTTPRequestHandler):

    def responder_json(self, codigo, datos):
        cuerpo = json.dumps(datos, ensure_ascii=False).encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def responder_html(self, codigo, html):
        cuerpo = html.encode("utf-8")
        self.send_response(codigo)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(cuerpo)))
        self.end_headers()
        self.wfile.write(cuerpo)

    def leer_json(self):
        try:
            largo = int(self.headers.get("Content-Length", 0))
        except:
            largo = 0

        if largo > MAX_BODY_BYTES:
            self.responder_json(413, {
                "ok": False,
                "error": "El contenido es demasiado grande"
            })
            return None

        try:
            contenido = self.rfile.read(largo).decode("utf-8")
            return json.loads(contenido)
        except:
            self.responder_json(400, {
                "ok": False,
                "error": "JSON no válido"
            })
            return None

    def usuario_autenticado(self):
        token = token_desde_header(self)
        if not token:
            self.responder_json(401, {
                "ok": False,
                "error": "Token requerido"
            })
            return None

        usuario = usuario_por_token(token)
        if not usuario:
            self.responder_json(401, {
                "ok": False,
                "error": "Token inválido"
            })
            return None

        return usuario

    def do_GET(self):
        if self.path == "/":
            try:
                with open("index.html", "r", encoding="utf-8") as f:
                    html = f.read()
                self.responder_html(200, html)
            except Exception as e:
                self.responder_html(500, f"<h1>Error</h1><pre>{e}</pre>")
            return

        if self.path == "/api/health":
            self.responder_json(200, {
                "ok": True,
                "mensaje": "API activa"
            })
            return

        if self.path == "/api/usuarios/perfil":
            usuario = self.usuario_autenticado()
            if not usuario:
                return

            self.responder_json(200, {
                "ok": True,
                "usuario": usuario
            })
            return

        if self.path == "/api/cartas/listar":
            usuario = self.usuario_autenticado()
            if not usuario:
                return

            con = obtener_conexion()
            cur = con.cursor()
            cur.execute(
                "SELECT id, titulo, fecha FROM cartas WHERE usuario_id = ? ORDER BY id DESC",
                (usuario["id"],)
            )
            filas = cur.fetchall()
            con.close()

            cartas = []
            for fila in filas:
                cartas.append({
                    "id": fila["id"],
                    "titulo": fila["titulo"],
                    "fecha": fila["fecha"]
                })

            self.responder_json(200, {
                "ok": True,
                "cartas": cartas
            })
            return

        if self.path.startswith("/api/cartas/ver/"):
            usuario = self.usuario_autenticado()
            if not usuario:
                return

            prefijo = "/api/cartas/ver/"
            valor = self.path[len(prefijo):]

            if not valor.isdigit():
                self.responder_json(400, {
                    "ok": False,
                    "error": "Id de carta no válido"
                })
                return

            carta_id = int(valor)

            con = obtener_conexion()
            cur = con.cursor()
            cur.execute(
                "SELECT id, titulo, contenido, fecha FROM cartas WHERE id = ? AND usuario_id = ?",
                (carta_id, usuario["id"])
            )
            fila = cur.fetchone()
            con.close()

            if not fila:
                self.responder_json(404, {
                    "ok": False,
                    "error": "Carta no encontrada"
                })
                return

            self.responder_json(200, {
                "ok": True,
                "carta": {
                    "id": fila["id"],
                    "titulo": fila["titulo"],
                    "contenido": fila["contenido"],
                    "fecha": fila["fecha"]
                }
            })
            return

        self.responder_json(404, {
            "ok": False,
            "error": "Ruta no encontrada"
        })

    def do_POST(self):
        if self.path == "/api/usuarios/registro":
            datos = self.leer_json()
            if datos is None:
                return

            nombre = str(datos.get("nombre", "")).strip()
            password = str(datos.get("password", "")).strip()

            if not nombre or not password:
                self.responder_json(400, {
                    "ok": False,
                    "error": "Faltan nombre o password"
                })
                return

            if len(nombre) < 3:
                self.responder_json(400, {
                    "ok": False,
                    "error": "El nombre debe tener al menos 3 caracteres"
                })
                return

            if len(password) < 4:
                self.responder_json(400, {
                    "ok": False,
                    "error": "La password debe tener al menos 4 caracteres"
                })
                return

            password_hash = hash_password(password)

            con = obtener_conexion()
            cur = con.cursor()

            try:
                while True:
                    identificacion = generar_identificacion()
                    token = generar_token()
                    try:
                        cur.execute(
                            "INSERT INTO usuarios (nombre, password_hash, identificacion, token) VALUES (?, ?, ?, ?)",
                            (nombre, password_hash, identificacion, token)
                        )
                        con.commit()
                        break
                    except sqlite3.IntegrityError as e:
                        texto_error = str(e).lower()
                        if "nombre" in texto_error:
                            con.close()
                            self.responder_json(409, {
                                "ok": False,
                                "error": "Ese nombre ya existe"
                            })
                            return

                con.close()

                self.responder_json(201, {
                    "ok": True,
                    "mensaje": "Usuario creado",
                    "identificacion": identificacion,
                    "token": token
                })
                return

            except Exception as e:
                con.close()
                self.responder_json(500, {
                    "ok": False,
                    "error": f"Error interno: {e}"
                })
                return

        if self.path == "/api/usuarios/login":
            datos = self.leer_json()
            if datos is None:
                return

            nombre = str(datos.get("nombre", "")).strip()
            password = str(datos.get("password", "")).strip()

            if not nombre or not password:
                self.responder_json(400, {
                    "ok": False,
                    "error": "Faltan nombre o password"
                })
                return

            con = obtener_conexion()
            cur = con.cursor()
            cur.execute(
                "SELECT id, nombre, password_hash, identificacion, token FROM usuarios WHERE nombre = ?",
                (nombre,)
            )
            fila = cur.fetchone()
            con.close()

            if not fila or not verificar_password(password, fila["password_hash"]):
                self.responder_json(401, {
                    "ok": False,
                    "error": "Credenciales incorrectas"
                })
                return

            self.responder_json(200, {
                "ok": True,
                "mensaje": "Login correcto",
                "token": fila["token"],
                "identificacion": fila["identificacion"]
            })
            return

        if self.path == "/api/cartas/crear":
            usuario = self.usuario_autenticado()
            if not usuario:
                return

            datos = self.leer_json()
            if datos is None:
                return

            titulo = str(datos.get("titulo", "")).strip()
            contenido = str(datos.get("contenido", "")).strip()

            if not titulo or not contenido:
                self.responder_json(400, {
                    "ok": False,
                    "error": "Faltan titulo o contenido"
                })
                return

            fecha = datetime.now().isoformat()

            con = obtener_conexion()
            cur = con.cursor()
            cur.execute(
                "INSERT INTO cartas (usuario_id, titulo, contenido, fecha) VALUES (?, ?, ?, ?)",
                (usuario["id"], titulo, contenido, fecha)
            )
            carta_id = cur.lastrowid
            con.commit()
            con.close()

            self.responder_json(201, {
                "ok": True,
                "mensaje": "Carta guardada",
                "carta": {
                    "id": carta_id,
                    "titulo": titulo,
                    "fecha": fecha
                }
            })
            return

        self.responder_json(404, {
            "ok": False,
            "error": "Ruta no encontrada"
        })

if __name__ == "__main__":
    iniciar_bd()
    servidor = HTTPServer(("0.0.0.0", 8000), MiServidor)
    print("Servidor escuchando en puerto 8000...")
    servidor.serve_forever()
