import sqlite3
import hashlib
import datetime
import logging
import threading
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, scrolledtext
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
import re

# Configuración de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('inventario_auditoria.log'),
        logging.StreamHandler()
    ]
)

@dataclass
class Usuario:
    id: int
    username: str
    nombre: str
    email: str
    rol: str
    activo: bool
    departamento: str

@dataclass
class ItemInventario:
    id: str
    tipo: str
    nombre: str
    modelo: str
    serial: str
    estado: str
    ubicacion: str
    departamento: str
    responsable: str
    fecha_adquisicion: str
    valor: float
    cantidad: int
    stock_minimo: int
    observaciones: str
    usuario_modificacion: str
    fecha_actualizacion: str

@dataclass
class Auditoria:
    id: int
    usuario: str
    accion: str
    modulo: str
    descripcion: str
    fecha: str
    ip: str

class SistemaAuditoria:
    """Sistema de auditoría para el componente de Supervisión del SCI"""
    
    def __init__(self, db_name: str):
        self.db_name = db_name
        self._inicializar_tabla_auditoria()
    
    def _inicializar_tabla_auditoria(self):
        """Inicializa la tabla de auditoría"""
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS auditoria (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        usuario TEXT NOT NULL,
                        accion TEXT NOT NULL,
                        modulo TEXT NOT NULL,
                        descripcion TEXT NOT NULL,
                        fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        ip TEXT DEFAULT 'localhost',
                        detalles TEXT
                    )
                ''')
                
                conn.commit()
                
        except sqlite3.Error as e:
            logging.error(f"Error al inicializar tabla de auditoría: {e}")
    
    def registrar_evento(self, usuario: str, accion: str, modulo: str, 
                        descripcion: str, detalles: str = None) -> bool:
        """Registra un evento en el sistema de auditoría"""
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                
                cursor.execute('''
                    INSERT INTO auditoria (usuario, accion, modulo, descripcion, detalles)
                    VALUES (?, ?, ?, ?, ?)
                ''', (usuario, accion, modulo, descripcion, detalles))
                
                conn.commit()
                return True
                
        except sqlite3.Error as e:
            logging.error(f"Error al registrar evento de auditoría: {e}")
            return False
    
    def obtener_auditoria(self, limite: int = 100) -> List[Auditoria]:
        """Obtiene los registros de auditoría"""
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, usuario, accion, modulo, descripcion, fecha, ip
                    FROM auditoria 
                    ORDER BY fecha DESC 
                    LIMIT ?
                ''', (limite,))
                
                resultados = cursor.fetchall()
                return [Auditoria(*fila) for fila in resultados]
                
        except sqlite3.Error as e:
            logging.error(f"Error al obtener auditoría: {e}")
            return []

class ValidadorSCI:
    """Sistema de validación para el componente de Gestión de Riesgos del SCI"""
    
    @staticmethod
    def validar_cantidad(cantidad: Any) -> Tuple[bool, str]:
        """Valida que la cantidad sea positiva"""
        try:
            valor = float(cantidad)
            if valor < 0:
                return False, "La cantidad no puede ser negativa"
            if not valor.is_integer():
                return False, "La cantidad debe ser un número entero"
            return True, "Cantidad válida"
        except (ValueError, TypeError):
            return False, "La cantidad debe ser un número válido"
    
    @staticmethod
    def validar_valor(valor: Any) -> Tuple[bool, str]:
        """Valida que el valor sea positivo"""
        try:
            valor_float = float(valor)
            if valor_float < 0:
                return False, "El valor no puede ser negativo"
            return True, "Valor válido"
        except (ValueError, TypeError):
            return False, "El valor debe ser un número válido"
    
    @staticmethod
    def validar_serial(serial: str) -> Tuple[bool, str]:
        """Valida el formato del serial"""
        if not serial or len(serial.strip()) < 3:
            return False, "El serial debe tener al menos 3 caracteres"
        if len(serial) > 50:
            return False, "El serial no puede exceder 50 caracteres"
        return True, "Serial válido"
    
    @staticmethod
    def validar_email(email: str) -> Tuple[bool, str]:
        """Valida el formato del email"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if re.match(pattern, email):
            return True, "Email válido"
        return False, "Formato de email inválido"
    
    @staticmethod
    def validar_stock_minimo(stock_actual: int, stock_minimo: int) -> Tuple[bool, str]:
        """Valida las reglas de stock mínimo"""
        if stock_minimo < 0:
            return False, "El stock mínimo no puede ser negativo"
        if stock_actual < stock_minimo:
            return False, f"Alerta: Stock actual ({stock_actual}) por debajo del mínimo ({stock_minimo})"
        return True, "Stock válido"

class SistemaAutenticacionSCI:
    """Sistema de autenticación con componentes del SCI - Eje Cultura Organizacional"""
    
    def __init__(self, db_name: str = "inventario_sci.db"):
        self.db_name = db_name
        self.usuario_actual = None
        self.auditoria = SistemaAuditoria(db_name)
        self._inicializar_base_datos()
        
    def _inicializar_base_datos(self):
        """Inicializa la base de datos con todas las tablas necesarias"""
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                
                # Tabla de usuarios con segregación de funciones
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS usuarios (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        nombre TEXT NOT NULL,
                        email TEXT UNIQUE NOT NULL,
                        rol TEXT NOT NULL CHECK(rol IN ('admin', 'gerente', 'inventario_entrada', 'inventario_salida', 'consulta')),
                        departamento TEXT NOT NULL,
                        activo BOOLEAN DEFAULT TRUE,
                        fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        ultimo_login TIMESTAMP,
                        intentos_fallidos INTEGER DEFAULT 0,
                        bloqueado_hasta TIMESTAMP
                    )
                ''')
                
                # Insertar usuario admin por defecto
                cursor.execute("SELECT COUNT(*) FROM usuarios WHERE username = 'admin'")
                if cursor.fetchone()[0] == 0:
                    password_hash = self._hash_password('Admin123!')
                    cursor.execute('''
                        INSERT INTO usuarios (username, password_hash, nombre, email, rol, departamento)
                        VALUES (?, ?, ?, ?, ?, ?)
                    ''', ('admin', password_hash, 'Administrador Sistema', 'admin@ingenieria.edu', 'admin', 'Sistemas'))
                
                conn.commit()
                
                # Registrar evento de inicialización
                self.auditoria.registrar_evento('sistema', 'inicializacion', 'sistema', 
                                               'Base de datos inicializada correctamente')
                
        except sqlite3.Error as e:
            logging.error(f"Error al inicializar base de datos: {e}")
            raise

    def _hash_password(self, password: str) -> str:
        """Hashea la contraseña usando SHA-256 con salt"""
        salt = "sci_ingenieria_2024"
        return hashlib.sha256(f"{salt}{password}".encode()).hexdigest()

    def login(self, username: str, password: str) -> Tuple[bool, str]:
        """Autentica al usuario con control de intentos fallidos"""
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT id, username, nombre, email, rol, departamento, activo, 
                           password_hash, intentos_fallidos, bloqueado_hasta
                    FROM usuarios WHERE username = ?
                ''', (username,))
                
                usuario_data = cursor.fetchone()
                
                if not usuario_data:
                    self.auditoria.registrar_evento(username, 'login_fallido', 'autenticacion', 
                                                   'Usuario no encontrado')
                    return False, "Usuario no encontrado"
                
                # Verificar bloqueo por intentos fallidos
                if usuario_data[9]:  # bloqueado_hasta
                    bloqueo_hasta = datetime.datetime.strptime(usuario_data[9], '%Y-%m-%d %H:%M:%S')
                    if datetime.datetime.now() < bloqueo_hasta:
                        tiempo_restante = bloqueo_hasta - datetime.datetime.now()
                        return False, f"Usuario bloqueado. Intente en {int(tiempo_restante.total_seconds() / 60)} minutos"
                
                if not usuario_data[6]:  # activo
                    self.auditoria.registrar_evento(username, 'login_fallido', 'autenticacion', 
                                                   'Usuario inactivo')
                    return False, "Usuario inactivo"
                
                if usuario_data[7] != self._hash_password(password):
                    # Incrementar intentos fallidos
                    nuevos_intentos = usuario_data[8] + 1
                    cursor.execute('''
                        UPDATE usuarios SET intentos_fallidos = ? WHERE id = ?
                    ''', (nuevos_intentos, usuario_data[0]))
                    
                    # Verificar si debe bloquearse
                    max_intentos = 3
                    if nuevos_intentos >= max_intentos:
                        minutos_bloqueo = 30
                        bloqueo_hasta = datetime.datetime.now() + datetime.timedelta(minutes=minutos_bloqueo)
                        
                        cursor.execute('''
                            UPDATE usuarios SET bloqueado_hasta = ? WHERE id = ?
                        ''', (bloqueo_hasta.strftime('%Y-%m-%d %H:%M:%S'), usuario_data[0]))
                        
                        conn.commit()
                        self.auditoria.registrar_evento(username, 'bloqueo_usuario', 'autenticacion', 
                                                       f'Usuario bloqueado por {minutos_bloqueo} minutos')
                        return False, f"Demasiados intentos fallidos. Usuario bloqueado por {minutos_bloqueo} minutos"
                    
                    conn.commit()
                    self.auditoria.registrar_evento(username, 'login_fallido', 'autenticacion', 
                                                   f'Contraseña incorrecta. Intentos: {nuevos_intentos}')
                    return False, "Contraseña incorrecta"
                
                # Login exitoso - resetear intentos fallidos
                cursor.execute('''
                    UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL,
                    ultimo_login = CURRENT_TIMESTAMP WHERE id = ?
                ''', (usuario_data[0],))
                
                conn.commit()
                
                self.usuario_actual = Usuario(
                    id=usuario_data[0],
                    username=usuario_data[1],
                    nombre=usuario_data[2],
                    email=usuario_data[3],
                    rol=usuario_data[4],
                    departamento=usuario_data[5],
                    activo=usuario_data[6]
                )
                
                self.auditoria.registrar_evento(username, 'login_exitoso', 'autenticacion', 
                                               f'Login exitoso. Rol: {usuario_data[4]}')
                
                return True, f"Bienvenido {usuario_data[2]}"
                
        except sqlite3.Error as e:
            self.auditoria.registrar_evento(username, 'error_sistema', 'autenticacion', 
                                           f'Error de base de datos: {str(e)}')
            return False, f"Error de sistema: {str(e)}"

    def verificar_permiso(self, permiso_requerido: str, accion: str = None) -> bool:
        """Verifica permisos con segregación de funciones"""
        if not self.usuario_actual:
            return False
        
        # Segregación de funciones estricta
        segregacion_funciones = {
            'inventario_entrada': ['agregar_item', 'recibir_material'],
            'inventario_salida': ['retirar_item', 'aprobar_salida'],
            'gerente': ['aprobar_salida', 'ver_reportes', 'configurar_sistema'],
            'admin': ['gestion_usuarios', 'auditoria', 'configurar_sistema']
        }
        
        # Verificar segregación de funciones
        if accion and self.usuario_actual.rol in segregacion_funciones:
            if accion not in segregacion_funciones[self.usuario_actual.rol]:
                return False
        
        # Jerarquía de permisos
        permisos = {
            'admin': ['admin', 'gerente', 'inventario_entrada', 'inventario_salida', 'consulta'],
            'gerente': ['gerente', 'inventario_entrada', 'inventario_salida', 'consulta'],
            'inventario_entrada': ['inventario_entrada', 'consulta'],
            'inventario_salida': ['inventario_salida', 'consulta'],
            'consulta': ['consulta']
        }
        
        return self.usuario_actual.rol in permisos.get(permiso_requerido, [])

    def listar_usuarios(self) -> List[Usuario]:
        """Lista todos los usuarios (solo admin)"""
        if not self.verificar_permiso('admin'):
            return []
        
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT id, username, nombre, email, rol, departamento, activo FROM usuarios")
                resultados = cursor.fetchall()
                return [Usuario(*fila) for fila in resultados]
        except sqlite3.Error as e:
            logging.error(f"Error al listar usuarios: {e}")
            return []

    def crear_usuario(self, usuario_data: Dict) -> Tuple[bool, str]:
        """Crea un nuevo usuario (solo admin)"""
        if not self.verificar_permiso('admin'):
            return False, "Permiso denegado: se requiere rol admin"
        
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                
                # Verificar si el username ya existe
                cursor.execute("SELECT id FROM usuarios WHERE username = ?", (usuario_data['username'],))
                if cursor.fetchone():
                    return False, "El nombre de usuario ya existe"
                
                # Verificar si el email ya existe
                cursor.execute("SELECT id FROM usuarios WHERE email = ?", (usuario_data['email'],))
                if cursor.fetchone():
                    return False, "El email ya está registrado"
                
                # Hashear contraseña
                password_hash = self._hash_password(usuario_data['password'])
                
                # Insertar usuario
                cursor.execute('''
                    INSERT INTO usuarios (username, password_hash, nombre, email, rol, departamento, activo)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    usuario_data['username'],
                    password_hash,
                    usuario_data['nombre'],
                    usuario_data['email'],
                    usuario_data['rol'],
                    usuario_data['departamento'],
                    usuario_data.get('activo', True)
                ))
                
                conn.commit()
                
                self.auditoria.registrar_evento(
                    self.usuario_actual.username, 'crear_usuario', 'usuarios',
                    f'Usuario {usuario_data["username"]} creado', str(usuario_data)
                )
                
                return True, "Usuario creado exitosamente"
                
        except sqlite3.Error as e:
            return False, f"Error al crear usuario: {str(e)}"

    def modificar_usuario(self, username: str, cambios: Dict) -> Tuple[bool, str]:
        """Modifica un usuario existente (solo admin)"""
        if not self.verificar_permiso('admin'):
            return False, "Permiso denegado: se requiere rol admin"
        
        try:
            with sqlite3.connect(self.db_name) as conn:
                cursor = conn.cursor()
                
                # Construir query dinámica
                campos = []
                valores = []
                
                if 'password' in cambios:
                    campos.append("password_hash = ?")
                    valores.append(self._hash_password(cambios['password']))
                
                if 'nombre' in cambios:
                    campos.append("nombre = ?")
                    valores.append(cambios['nombre'])
                
                if 'email' in cambios:
                    campos.append("email = ?")
                    valores.append(cambios['email'])
                
                if 'rol' in cambios:
                    campos.append("rol = ?")
                    valores.append(cambios['rol'])
                
                if 'departamento' in cambios:
                    campos.append("departamento = ?")
                    valores.append(cambios['departamento'])
                
                if 'activo' in cambios:
                    campos.append("activo = ?")
                    valores.append(cambios['activo'])
                
                if not campos:
                    return False, "No se especificaron cambios"
                
                valores.append(username)
                query = f"UPDATE usuarios SET {', '.join(campos)} WHERE username = ?"
                
                cursor.execute(query, valores)
                conn.commit()
                
                self.auditoria.registrar_evento(
                    self.usuario_actual.username, 'modificar_usuario', 'usuarios',
                    f'Usuario {username} modificado', str(cambios)
                )
                
                return True, "Usuario modificado exitosamente"
                
        except sqlite3.Error as e:
            return False, f"Error al modificar usuario: {str(e)}"

    def logout(self):
        """Cierra la sesión del usuario"""
        if self.usuario_actual:
            self.auditoria.registrar_evento(
                self.usuario_actual.username, 'logout', 'autenticacion', 
                'Usuario cerró sesión'
            )
            self.usuario_actual = None

class SistemaInventarioSCI:
    """Sistema de inventario con controles SCI - Eje Gestión de Riesgos"""
    
    def __init__(self, auth_system: SistemaAutenticacionSCI):
        self.auth = auth_system
        self.auditoria = auth_system.auditoria
        self.validador = ValidadorSCI()
        self.lock = threading.Lock()
        self._inicializar_tablas_inventario()
        self._inicializar_alertas()
    
    def _inicializar_tablas_inventario(self):
        """Inicializa las tablas de inventario"""
        try:
            with sqlite3.connect(self.auth.db_name) as conn:
                cursor = conn.cursor()
                
                # Tabla de items de inventario
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS inventario (
                        id TEXT PRIMARY KEY,
                        tipo TEXT NOT NULL CHECK(tipo IN ('computador', 'monitor', 'impresora', 'mueble', 'proyector', 'red')),
                        nombre TEXT NOT NULL,
                        modelo TEXT,
                        serial TEXT UNIQUE,
                        estado TEXT NOT NULL CHECK(estado IN ('excelente', 'bueno', 'regular', 'malo', 'baja')),
                        ubicacion TEXT NOT NULL,
                        departamento TEXT NOT NULL,
                        responsable TEXT NOT NULL,
                        fecha_adquisicion DATE,
                        valor REAL CHECK(valor >= 0),
                        cantidad INTEGER CHECK(cantidad >= 0),
                        stock_minimo INTEGER CHECK(stock_minimo >= 0),
                        observaciones TEXT,
                        usuario_modificacion TEXT NOT NULL,
                        fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        fecha_actualizacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                conn.commit()
                
        except sqlite3.Error as e:
            logging.error(f"Error al inicializar tablas de inventario: {e}")
    
    def _inicializar_alertas(self):
        """Inicializa el sistema de alertas en tiempo real"""
        self.alertas_activas = []
        self.ultima_verificacion = datetime.datetime.now()
    
    def verificar_alertas_stock(self):
        """Verifica alertas de stock en tiempo real"""
        try:
            with sqlite3.connect(self.auth.db_name) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT i.id, i.nombre, i.cantidad, i.stock_minimo, i.ubicacion
                    FROM inventario i
                    WHERE i.cantidad <= i.stock_minimo AND i.estado != 'baja'
                ''')
                
                items_bajo_stock = cursor.fetchall()
                
                for item in items_bajo_stock:
                    alerta = {
                        'item_id': item[0],
                        'nombre': item[1],
                        'stock_actual': item[2],
                        'stock_minimo': item[3],
                        'ubicacion': item[4],
                        'fecha': datetime.datetime.now().isoformat()
                    }
                    
                    if alerta not in self.alertas_activas:
                        self.alertas_activas.append(alerta)
                        self.auditoria.registrar_evento(
                            'sistema', 'alerta_stock', 'inventario',
                            f'Alerta stock bajo: {item[1]} ({item[2]}/{item[3]})',
                            str(alerta)
                        )
                
                return items_bajo_stock
                
        except sqlite3.Error as e:
            logging.error(f"Error al verificar alertas: {e}")
            return []

    def _generar_id_item(self, tipo: str, nombre: str) -> str:
        """Genera un ID único para el item"""
        timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        return f"{tipo[:3].upper()}-{hashlib.md5(f'{nombre}{timestamp}'.encode()).hexdigest()[:6].upper()}"

    def _validar_item(self, item_data: Dict) -> Tuple[bool, str]:
        """Valida los datos de un item de inventario"""
        try:
            campos_obligatorios = ['tipo', 'nombre', 'estado', 'ubicacion', 'departamento', 'responsable']
            for campo in campos_obligatorios:
                if not item_data.get(campo):
                    return False, f"Campo obligatorio faltante: {campo}"
            
            # Validar tipos permitidos
            tipos_permitidos = ['computador', 'monitor', 'impresora', 'mueble', 'proyector', 'red']
            if item_data.get('tipo') not in tipos_permitidos:
                return False, f"Tipo no válido. Permitidos: {', '.join(tipos_permitidos)}"
            
            # Validar estados permitidos
            estados_permitidos = ['excelente', 'bueno', 'regular', 'malo', 'baja']
            if item_data.get('estado') not in estados_permitidos:
                return False, f"Estado no válido. Permitidos: {', '.join(estados_permitidos)}"
            
            # Validar valor
            if item_data.get('valor') and item_data['valor'] < 0:
                return False, "El valor no puede ser negativo"
            
            # Validar cantidad
            if item_data.get('cantidad', 0) < 0:
                return False, "La cantidad no puede ser negativa"
            
            # Validar stock mínimo
            if item_data.get('stock_minimo', 0) < 0:
                return False, "El stock mínimo no puede ser negativo"
            
            return True, "Validación exitosa"
            
        except Exception as e:
            return False, f"Error en validación: {str(e)}"

    def agregar_item(self, item_data: Dict) -> Tuple[bool, str]:
        """Agrega un nuevo item al inventario"""
        if not self.auth.verificar_permiso('inventario_entrada', 'agregar_item'):
            return False, "Permiso denegado: se requiere rol inventario_entrada"
        
        # Validar datos
        es_valido, mensaje = self._validar_item(item_data)
        if not es_valido:
            return False, mensaje
        
        with self.lock:
            try:
                with sqlite3.connect(self.auth.db_name) as conn:
                    cursor = conn.cursor()
                    
                    # Generar ID único
                    item_id = self._generar_id_item(item_data['tipo'], item_data['nombre'])
                    
                    # Insertar item
                    cursor.execute('''
                        INSERT INTO inventario 
                        (id, tipo, nombre, modelo, serial, estado, ubicacion, departamento, 
                         responsable, fecha_adquisicion, valor, cantidad, stock_minimo, observaciones, usuario_modificacion)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        item_id,
                        item_data['tipo'],
                        item_data['nombre'],
                        item_data.get('modelo', ''),
                        item_data.get('serial', ''),
                        item_data['estado'],
                        item_data['ubicacion'],
                        item_data['departamento'],
                        item_data['responsable'],
                        item_data.get('fecha_adquisicion'),
                        item_data.get('valor', 0),
                        item_data.get('cantidad', 1),
                        item_data.get('stock_minimo', 1),
                        item_data.get('observaciones', ''),
                        self.auth.usuario_actual.username
                    ))
                    
                    # Registrar movimiento
                    self.auditoria.registrar_evento(
                        self.auth.usuario_actual.username, 'agregar_item', 'inventario',
                        f'Item {item_id} agregado: {item_data["nombre"]}',
                        str(item_data)
                    )
                    
                    conn.commit()
                    return True, f"Item agregado exitosamente. ID: {item_id}"
                    
            except sqlite3.IntegrityError as e:
                if "UNIQUE constraint failed: inventario.serial" in str(e):
                    return False, "El número de serie ya existe en el sistema"
                return False, "Error de integridad en la base de datos"
            except sqlite3.Error as e:
                return False, f"Error de base de datos: {str(e)}"

    def listar_items(self, filtro_tipo: str = None, filtro_ubicacion: str = None) -> List[ItemInventario]:
        """Lista items del inventario con filtros opcionales"""
        if not self.auth.verificar_permiso('consulta'):
            return []
        
        try:
            with sqlite3.connect(self.auth.db_name) as conn:
                cursor = conn.cursor()
                
                query = "SELECT * FROM inventario WHERE 1=1"
                params = []
                
                if filtro_tipo:
                    query += " AND tipo = ?"
                    params.append(filtro_tipo)
                
                if filtro_ubicacion:
                    query += " AND ubicacion LIKE ?"
                    params.append(f'%{filtro_ubicacion}%')
                
                query += " ORDER BY tipo, nombre"
                
                cursor.execute(query, params)
                resultados = cursor.fetchall()
                
                items = []
                for fila in resultados:
                    items.append(ItemInventario(
                        id=fila[0],
                        tipo=fila[1],
                        nombre=fila[2],
                        modelo=fila[3],
                        serial=fila[4],
                        estado=fila[5],
                        ubicacion=fila[6],
                        departamento=fila[7],
                        responsable=fila[8],
                        fecha_adquisicion=fila[9],
                        valor=fila[10],
                        cantidad=fila[11],
                        stock_minimo=fila[12],
                        observaciones=fila[13],
                        usuario_modificacion=fila[14],
                        fecha_actualizacion=fila[16]
                    ))
                
                return items
                
        except sqlite3.Error as e:
            logging.error(f"Error al listar items: {e}")
            return []

    def obtener_tipos_items(self) -> List[str]:
        """Obtiene la lista de tipos de items disponibles"""
        return ['computador', 'monitor', 'impresora', 'mueble', 'proyector', 'red']

    def obtener_estados_items(self) -> List[str]:
        """Obtiene la lista de estados disponibles"""
        return ['excelente', 'bueno', 'regular', 'malo', 'baja']

    def obtener_resumen_inventario(self) -> Dict[str, Any]:
        """Obtiene un resumen estadístico del inventario"""
        try:
            with sqlite3.connect(self.auth.db_name) as conn:
                cursor = conn.cursor()
                
                # Total de items
                cursor.execute("SELECT COUNT(*) FROM inventario WHERE estado != 'baja'")
                total_items = cursor.fetchone()[0]
                
                # Valor total del inventario
                cursor.execute("SELECT SUM(valor * cantidad) FROM inventario WHERE estado != 'baja'")
                valor_total = cursor.fetchone()[0] or 0
                
                # Items por tipo
                cursor.execute('''
                    SELECT tipo, COUNT(*) 
                    FROM inventario 
                    WHERE estado != 'baja' 
                    GROUP BY tipo
                ''')
                items_por_tipo = cursor.fetchall()
                
                # Items por estado
                cursor.execute('''
                    SELECT estado, COUNT(*) 
                    FROM inventario 
                    WHERE estado != 'baja' 
                    GROUP BY estado
                ''')
                items_por_estado = cursor.fetchall()
                
                return {
                    'total_items': total_items,
                    'valor_total': valor_total,
                    'items_por_tipo': items_por_tipo,
                    'items_por_estado': items_por_estado
                }
                
        except sqlite3.Error as e:
            logging.error(f"Error al obtener resumen: {e}")
            return {}

class InterfazGraficaSCI:
    """Interfaz gráfica con componentes SCI"""
    
    def __init__(self):
        self.auth = SistemaAutenticacionSCI()
        self.inventario = SistemaInventarioSCI(self.auth)
        self.root = tk.Tk()
        self.root.title("Sistema de Gestión de Inventario SCI - Facultad de Ingeniería")
        self.root.geometry("1200x800")
        self.configure_styles()
        self.mostrar_login()
    
    def configure_styles(self):
        """Configura los estilos visuales"""
        self.style = ttk.Style()
        self.style.configure('SCI.TFrame', background='#f5f8ff')
        self.style.configure('SCI.TLabel', background='#f5f8ff', font=('Arial', 10))
        self.style.configure('SCI.TButton', font=('Arial', 10), padding=5)
        self.style.configure('Title.TLabel', font=('Arial', 16, 'bold'), foreground='#2c3e50')
        self.style.configure('Header.TLabel', font=('Arial', 12, 'bold'), foreground='#34495e')
        self.style.configure('Alerta.TLabel', font=('Arial', 10, 'bold'), foreground='#e74c3c')
        self.style.configure('Exito.TLabel', font=('Arial', 10, 'bold'), foreground='#27ae60')
    
    def mostrar_login(self):
        """Muestra la pantalla de login"""
        self.limpiar_ventana()
        
        main_frame = ttk.Frame(self.root, style='SCI.TFrame', padding=50)
        main_frame.place(relx=0.5, rely=0.5, anchor=tk.CENTER)
        
        # Logo o título
        ttk.Label(main_frame, text="🔐 SISTEMA DE INVENTARIO SCI", 
                 style='Title.TLabel').grid(row=0, column=0, columnspan=2, pady=20)
        
        ttk.Label(main_frame, text="Facultad de Ingeniería", 
                 style='Header.TLabel').grid(row=1, column=0, columnspan=2, pady=5)
        
        # Campos de login
        ttk.Label(main_frame, text="Usuario:", style='SCI.TLabel').grid(row=2, column=0, pady=10, sticky=tk.E)
        self.entry_usuario = ttk.Entry(main_frame, width=25, font=('Arial', 11))
        self.entry_usuario.grid(row=2, column=1, pady=10, padx=10)
        
        ttk.Label(main_frame, text="Contraseña:", style='SCI.TLabel').grid(row=3, column=0, pady=10, sticky=tk.E)
        self.entry_password = ttk.Entry(main_frame, width=25, show='*', font=('Arial', 11))
        self.entry_password.grid(row=3, column=1, pady=10, padx=10)
        
        # Botones
        btn_frame = ttk.Frame(main_frame)
        btn_frame.grid(row=4, column=0, columnspan=2, pady=20)
        
        ttk.Button(btn_frame, text="Ingresar", command=self.intentar_login, 
                  style='SCI.TButton').pack(side=tk.LEFT, padx=10)
        ttk.Button(btn_frame, text="Salir", command=self.root.quit, 
                  style='SCI.TButton').pack(side=tk.LEFT, padx=10)
        
        # Focus y bindings
        self.entry_usuario.focus()
        self.entry_password.bind('<Return>', lambda e: self.intentar_login())
        
        # Información de credenciales
        ttk.Label(main_frame, text="Usuario: admin / Contraseña: Admin123!", 
                 style='SCI.TLabel', foreground='gray').grid(row=5, column=0, columnspan=2, pady=10)
    
    def intentar_login(self):
        """Intenta autenticar al usuario"""
        usuario = self.entry_usuario.get().strip()
        password = self.entry_password.get()
        
        if not usuario or not password:
            messagebox.showerror("Error", "Por favor complete todos los campos")
            return
        
        success, mensaje = self.auth.login(usuario, password)
        if success:
            messagebox.showinfo("Éxito", mensaje)
            self.mostrar_panel_control()
        else:
            messagebox.showerror("Error", mensaje)
    
    def mostrar_panel_control(self):
        """Panel de control principal con dashboard SCI"""
        self.limpiar_ventana()
        
        main_frame = ttk.Frame(self.root, style='SCI.TFrame', padding=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header con información del usuario y alertas
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(header_frame, text=f"👤 Usuario: {self.auth.usuario_actual.nombre}", 
                 style='Header.TLabel').pack(side=tk.LEFT)
        ttk.Label(header_frame, text=f"🏢 Departamento: {self.auth.usuario_actual.departamento}", 
                 style='Header.TLabel').pack(side=tk.LEFT, padx=20)
        ttk.Label(header_frame, text=f"🎯 Rol: {self.auth.usuario_actual.rol.upper()}", 
                 style='Header.TLabel').pack(side=tk.LEFT, padx=20)
        
        # Botón de alertas
        alertas = self.inventario.verificar_alertas_stock()
        if alertas:
            ttk.Button(header_frame, text=f"⚠️ Alertas ({len(alertas)})", 
                      command=self.mostrar_alertas, style='Alerta.TLabel').pack(side=tk.RIGHT, padx=10)
        
        ttk.Button(header_frame, text="🔒 Cerrar Sesión", 
                  command=self.cerrar_sesion).pack(side=tk.RIGHT)
        
        # Resumen del inventario
        resumen = self.inventario.obtener_resumen_inventario()
        
        # Contenido principal
        content_frame = ttk.Frame(main_frame)
        content_frame.pack(fill=tk.BOTH, expand=True, pady=20)
        
        ttk.Label(content_frame, text="📊 DASHBOARD PRINCIPAL", 
                 style='Title.TLabel').pack(pady=10)
        
        # Estadísticas
        stats_frame = ttk.Frame(content_frame)
        stats_frame.pack(pady=20)
        
        ttk.Label(stats_frame, text=f"📦 Total de Items: {resumen.get('total_items', 0)}", 
                 style='Header.TLabel').grid(row=0, column=0, padx=20, pady=5)
        ttk.Label(stats_frame, text=f"💰 Valor Total: ${resumen.get('valor_total', 0):,.2f}", 
                 style='Header.TLabel').grid(row=0, column=1, padx=20, pady=5)
        
        # Botones de acción según permisos
        btn_frame = ttk.Frame(content_frame)
        btn_frame.pack(pady=30)
        
        if self.auth.verificar_permiso('admin'):
            ttk.Button(btn_frame, text="👥 Gestión de Usuarios", 
                      width=20, command=self.mostrar_gestion_usuarios).pack(pady=10)
        
        if self.auth.verificar_permiso('inventario_entrada'):
            ttk.Button(btn_frame, text="📦 Ingresar Items", 
                      width=20, command=self.mostrar_ingreso_items).pack(pady=10)
        
        if self.auth.verificar_permiso('inventario_salida'):
            ttk.Button(btn_frame, text="📤 Retirar Items", 
                      width=20, command=self.mostrar_retiro_items).pack(pady=10)
        
        if self.auth.verificar_permiso('consulta'):
            ttk.Button(btn_frame, text="🔍 Ver Inventario", 
                      width=20, command=self.mostrar_ver_inventario).pack(pady=10)
        
        if self.auth.verificar_permiso('admin'):
            ttk.Button(btn_frame, text="📋 Auditoría del Sistema", 
                      width=20, command=self.mostrar_auditoria).pack(pady=10)
    
    def mostrar_gestion_usuarios(self):
        """Muestra la gestión de usuarios"""
        if not self.auth.verificar_permiso('admin'):
            messagebox.showerror("Error", "Permiso denegado: Se requiere rol admin")
            return
        
        self.limpiar_ventana()
        
        main_frame = ttk.Frame(self.root, style='SCI.TFrame', padding=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        ttk.Button(main_frame, text="← Volver", command=self.mostrar_panel_control).pack(anchor=tk.W)
        ttk.Label(main_frame, text="👥 GESTIÓN DE USUARIOS", style='Title.TLabel').pack(pady=10)
        
        # Botones de acción
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(pady=10)
        
        ttk.Button(btn_frame, text="➕ Crear Usuario", command=self.mostrar_crear_usuario).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="🔄 Actualizar Lista", command=self.actualizar_lista_usuarios).pack(side=tk.LEFT, padx=5)
        
        # Lista de usuarios
        ttk.Label(main_frame, text="Lista de Usuarios:", style='Header.TLabel').pack(anchor=tk.W, pady=10)
        
        # Treeview para usuarios
        columns = ('ID', 'Usuario', 'Nombre', 'Email', 'Rol', 'Departamento', 'Estado')
        self.tree_usuarios = ttk.Treeview(main_frame, columns=columns, show='headings', height=15)
        
        for col in columns:
            self.tree_usuarios.heading(col, text=col)
            self.tree_usuarios.column(col, width=120)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(main_frame, orient=tk.VERTICAL, command=self.tree_usuarios.yview)
        self.tree_usuarios.configure(yscrollcommand=scrollbar.set)
        
        self.tree_usuarios.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Cargar usuarios
        self.actualizar_lista_usuarios()
    
    def actualizar_lista_usuarios(self):
        """Actualiza la lista de usuarios"""
        for item in self.tree_usuarios.get_children():
            self.tree_usuarios.delete(item)
        
        usuarios = self.auth.listar_usuarios()
        for usuario in usuarios:
            estado = "Activo" if usuario.activo else "Inactivo"
            self.tree_usuarios.insert('', 'end', values=(
                usuario.id, usuario.username, usuario.nombre, 
                usuario.email, usuario.rol, usuario.departamento, estado
            ))
    
    def mostrar_crear_usuario(self):
        """Muestra el formulario para crear usuario"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Crear Nuevo Usuario")
        dialog.geometry("400x500")
        dialog.transient(self.root)
        dialog.grab_set()
        
        ttk.Label(dialog, text="Crear Nuevo Usuario", style='Title.TLabel').pack(pady=10)
        
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill=tk.BOTH, expand=True)
        
        # Campos del formulario
        campos = [
            ('username', 'Usuario:', 'entry'),
            ('password', 'Contraseña:', 'password'),
            ('nombre', 'Nombre completo:', 'entry'),
            ('email', 'Email:', 'entry'),
            ('rol', 'Rol:', 'combo'),
            ('departamento', 'Departamento:', 'entry')
        ]
        
        entries = {}
        for i, (key, label, tipo) in enumerate(campos):
            ttk.Label(frame, text=label).grid(row=i, column=0, sticky=tk.W, pady=5)
            
            if tipo == 'entry':
                entry = ttk.Entry(frame, width=25)
                entry.grid(row=i, column=1, pady=5, padx=10)
                entries[key] = entry
            elif tipo == 'password':
                entry = ttk.Entry(frame, width=25, show='*')
                entry.grid(row=i, column=1, pady=5, padx=10)
                entries[key] = entry
            elif tipo == 'combo':
                combo = ttk.Combobox(frame, width=23, values=['admin', 'gerente', 'inventario_entrada', 'inventario_salida', 'consulta'])
                combo.grid(row=i, column=1, pady=5, padx=10)
                combo.current(0)
                entries[key] = combo
        
        # Botones
        btn_frame = ttk.Frame(frame)
        btn_frame.grid(row=len(campos), column=0, columnspan=2, pady=20)
        
        ttk.Button(btn_frame, text="Crear", command=lambda: self.crear_usuario(dialog, entries)).pack(side=tk.LEFT, padx=10)
        ttk.Button(btn_frame, text="Cancelar", command=dialog.destroy).pack(side=tk.LEFT, padx=10)
    
    def crear_usuario(self, dialog, entries):
        """Crea un nuevo usuario"""
        usuario_data = {
            'username': entries['username'].get().strip(),
            'password': entries['password'].get(),
            'nombre': entries['nombre'].get().strip(),
            'email': entries['email'].get().strip(),
            'rol': entries['rol'].get(),
            'departamento': entries['departamento'].get().strip()
        }
        
        # Validaciones
        if not all(usuario_data.values()):
            messagebox.showerror("Error", "Todos los campos son obligatorios")
            return
        
        success, mensaje = self.auth.crear_usuario(usuario_data)
        if success:
            messagebox.showinfo("Éxito", mensaje)
            dialog.destroy()
            self.actualizar_lista_usuarios()
        else:
            messagebox.showerror("Error", mensaje)
    
    def mostrar_ingreso_items(self):
        """Muestra el formulario para ingresar items al inventario"""
        if not self.auth.verificar_permiso('inventario_entrada'):
            messagebox.showerror("Error", "Permiso denegado: Se requiere rol inventario_entrada")
            return
        
        self.limpiar_ventana()
        
        main_frame = ttk.Frame(self.root, style='SCI.TFrame', padding=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        ttk.Button(main_frame, text="← Volver", command=self.mostrar_panel_control).pack(anchor=tk.W)
        ttk.Label(main_frame, text="📦 INGRESO DE ITEMS AL INVENTARIO", style='Title.TLabel').pack(pady=10)
        
        # Formulario
        form_frame = ttk.Frame(main_frame)
        form_frame.pack(fill=tk.X, pady=10)
        
        campos = [
            ('tipo', 'Tipo de Item:', 'combo', self.inventario.obtener_tipos_items()),
            ('nombre', 'Nombre:', 'entry', None),
            ('modelo', 'Modelo:', 'entry', None),
            ('serial', 'Número de Serie:', 'entry', None),
            ('estado', 'Estado:', 'combo', self.inventario.obtener_estados_items()),
            ('ubicacion', 'Ubicación:', 'entry', None),
            ('departamento', 'Departamento:', 'entry', None),
            ('responsable', 'Responsable:', 'entry', None),
            ('fecha_adquisicion', 'Fecha Adquisición (YYYY-MM-DD):', 'entry', None),
            ('valor', 'Valor:', 'entry', None),
            ('cantidad', 'Cantidad:', 'entry', None),
            ('stock_minimo', 'Stock Mínimo:', 'entry', None),
            ('observaciones', 'Observaciones:', 'text', None)
        ]
        
        self.entries_items = {}
        for i, (key, label, tipo, opciones) in enumerate(campos):
            ttk.Label(form_frame, text=label).grid(row=i, column=0, sticky=tk.W, pady=5, padx=10)
            
            if tipo == 'entry':
                entry = ttk.Entry(form_frame, width=30)
                entry.grid(row=i, column=1, pady=5, padx=10)
                self.entries_items[key] = entry
            elif tipo == 'combo':
                combo = ttk.Combobox(form_frame, width=27, values=opciones)
                combo.grid(row=i, column=1, pady=5, padx=10)
                if opciones:
                    combo.current(0)
                self.entries_items[key] = combo
            elif tipo == 'text':
                entry = ttk.Entry(form_frame, width=30)
                entry.grid(row=i, column=1, pady=5, padx=10)
                self.entries_items[key] = entry
        
        # Botones
        btn_frame = ttk.Frame(main_frame)
        btn_frame.pack(pady=20)
        
        ttk.Button(btn_frame, text="➕ Agregar Item", command=self.agregar_item).pack(side=tk.LEFT, padx=10)
        ttk.Button(btn_frame, text="↩️ Volver", command=self.mostrar_panel_control).pack(side=tk.LEFT, padx=10)
    
    def agregar_item(self):
        """Agrega un nuevo item al inventario"""
        item_data = {}
        for key, entry in self.entries_items.items():
            value = entry.get().strip()
            if value:
                item_data[key] = value
        
        # Convertir valores numéricos
        for key in ['valor', 'cantidad', 'stock_minimo']:
            if key in item_data:
                try:
                    item_data[key] = float(item_data[key])
                except ValueError:
                    messagebox.showerror("Error", f"{key.replace('_', ' ').title()} debe ser un número válido")
                    return
        
        success, mensaje = self.inventario.agregar_item(item_data)
        if success:
            messagebox.showinfo("Éxito", mensaje)
            # Limpiar formulario
            for entry in self.entries_items.values():
                if isinstance(entry, ttk.Combobox):
                    entry.set('')
                else:
                    entry.delete(0, tk.END)
        else:
            messagebox.showerror("Error", mensaje)
    
    def mostrar_ver_inventario(self):
        """Muestra la visualización completa del inventario"""
        if not self.auth.verificar_permiso('consulta'):
            messagebox.showerror("Error", "Permiso denegado: Se requiere rol consulta")
            return
        
        self.limpiar_ventana()
        
        main_frame = ttk.Frame(self.root, style='SCI.TFrame', padding=20)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Header
        ttk.Button(main_frame, text="← Volver", command=self.mostrar_panel_control).pack(anchor=tk.W)
        ttk.Label(main_frame, text="🔍 INVENTARIO COMPLETO", style='Title.TLabel').pack(pady=10)
        
        # Filtros
        filter_frame = ttk.Frame(main_frame)
        filter_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(filter_frame, text="Filtrar por Tipo:").pack(side=tk.LEFT, padx=5)
        self.filtro_tipo = ttk.Combobox(filter_frame, values=self.inventario.obtener_tipos_items(), width=15)
        self.filtro_tipo.pack(side=tk.LEFT, padx=5)
        self.filtro_tipo.set('')
        
        ttk.Label(filter_frame, text="Filtrar por Ubicación:").pack(side=tk.LEFT, padx=5)
        self.filtro_ubicacion = ttk.Entry(filter_frame, width=20)
        self.filtro_ubicacion.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(filter_frame, text="🔍 Aplicar Filtros", command=self.aplicar_filtros).pack(side=tk.LEFT, padx=10)
        ttk.Button(filter_frame, text="🔄 Actualizar", command=self.actualizar_inventario).pack(side=tk.LEFT, padx=5)
        ttk.Button(filter_frame, text="📊 Estadísticas", command=self.mostrar_estadisticas).pack(side=tk.LEFT, padx=5)
        
        # Treeview para inventario
        columns = ('ID', 'Tipo', 'Nombre', 'Modelo', 'Serial', 'Estado', 'Ubicación', 'Departamento', 
                  'Responsable', 'Valor', 'Cantidad', 'Stock Mínimo')
        self.tree_inventario = ttk.Treeview(main_frame, columns=columns, show='headings', height=20)
        
        for col in columns:
            self.tree_inventario.heading(col, text=col)
            self.tree_inventario.column(col, width=100)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(main_frame, orient=tk.VERTICAL, command=self.tree_inventario.yview)
        self.tree_inventario.configure(yscrollcommand=scrollbar.set)
        
        self.tree_inventario.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Cargar inventario
        self.actualizar_inventario()
    
    def aplicar_filtros(self):
        """Aplica los filtros a la consulta de inventario"""
        self.actualizar_inventario()
    
    def actualizar_inventario(self):
        """Actualiza la lista del inventario"""
        for item in self.tree_inventario.get_children():
            self.tree_inventario.delete(item)
        
        filtro_tipo = self.filtro_tipo.get().strip() or None
        filtro_ubicacion = self.filtro_ubicacion.get().strip() or None
        
        items = self.inventario.listar_items(filtro_tipo, filtro_ubicacion)
        for item in items:
            self.tree_inventario.insert('', 'end', values=(
                item.id, item.tipo, item.nombre, item.modelo, item.serial, item.estado,
                item.ubicacion, item.departamento, item.responsable, f"${item.valor:.2f}",
                item.cantidad, item.stock_minimo
            ))
    
    def mostrar_estadisticas(self):
        """Muestra estadísticas del inventario"""
        resumen = self.inventario.obtener_resumen_inventario()
        
        dialog = tk.Toplevel(self.root)
        dialog.title("📊 Estadísticas del Inventario")
        dialog.geometry("500x400")
        
        ttk.Label(dialog, text="📊 ESTADÍSTICAS DEL INVENTARIO", style='Title.TLabel').pack(pady=10)
        
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill=tk.BOTH, expand=True)
        
        # Estadísticas generales
        ttk.Label(frame, text=f"📦 Total de Items: {resumen.get('total_items', 0)}", 
                 style='Header.TLabel').pack(anchor=tk.W, pady=5)
        ttk.Label(frame, text=f"💰 Valor Total: ${resumen.get('valor_total', 0):,.2f}", 
                 style='Header.TLabel').pack(anchor=tk.W, pady=5)
        
        # Items por tipo
        ttk.Label(frame, text="\n📋 Items por Tipo:", style='Header.TLabel').pack(anchor=tk.W, pady=10)
        for tipo, cantidad in resumen.get('items_por_tipo', []):
            ttk.Label(frame, text=f"   {tipo.title()}: {cantidad} items").pack(anchor=tk.W)
        
        # Items por estado
        ttk.Label(frame, text="\n🎯 Items por Estado:", style='Header.TLabel').pack(anchor=tk.W, pady=10)
        for estado, cantidad in resumen.get('items_por_estado', []):
            ttk.Label(frame, text=f"   {estado.title()}: {cantidad} items").pack(anchor=tk.W)
    
    def mostrar_retiro_items(self):
        """Muestra el retiro de items"""
        messagebox.showinfo("Info", "Módulo de retiro de items en desarrollo")
    
    def mostrar_alertas(self):
        """Muestra las alertas de stock"""
        alertas = self.inventario.alertas_activas
        
        dialog = tk.Toplevel(self.root)
        dialog.title("⚠️ Alertas de Stock")
        dialog.geometry("600x400")
        
        ttk.Label(dialog, text="Alertas de Stock en Tiempo Real", style='Title.TLabel').pack(pady=10)
        
        if not alertas:
            ttk.Label(dialog, text="No hay alertas activas", style='Exito.TLabel').pack(pady=20)
            return
        
        frame = ttk.Frame(dialog)
        frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Treeview para alertas
        tree = ttk.Treeview(frame, columns=('Item', 'Stock Actual', 'Stock Mínimo', 'Ubicación'), show='headings')
        tree.heading('Item', text='Item')
        tree.heading('Stock Actual', text='Stock Actual')
        tree.heading('Stock Mínimo', text='Stock Mínimo')
        tree.heading('Ubicación', text='Ubicación')
        
        for alerta in alertas:
            tree.insert('', 'end', values=(
                alerta['nombre'], alerta['stock_actual'], 
                alerta['stock_minimo'], alerta['ubicacion']
            ))
        
        tree.pack(fill=tk.BOTH, expand=True)
    
    def mostrar_auditoria(self):
        """Muestra la auditoría del sistema"""
        registros = self.auth.auditoria.obtener_auditoria(50)
        
        dialog = tk.Toplevel(self.root)
        dialog.title("📊 Auditoría del Sistema")
        dialog.geometry("900x500")
        
        ttk.Label(dialog, text="Registros de Auditoría del Sistema", style='Title.TLabel').pack(pady=10)
        
        frame = ttk.Frame(dialog)
        frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # Treeview para auditoría
        tree = ttk.Treeview(frame, columns=('Fecha', 'Usuario', 'Módulo', 'Acción', 'Descripción'), show='headings')
        tree.heading('Fecha', text='Fecha')
        tree.heading('Usuario', text='Usuario')
        tree.heading('Módulo', text='Módulo')
        tree.heading('Acción', text='Acción')
        tree.heading('Descripción', text='Descripción')
        
        for registro in registros:
            tree.insert('', 'end', values=(
                registro.fecha, registro.usuario, registro.modulo,
                registro.accion, registro.descripcion
            ))
        
        tree.pack(fill=tk.BOTH, expand=True)
    
    def cerrar_sesion(self):
        """Cierra la sesión y vuelve al login"""
        self.auth.logout()
        self.mostrar_login()
    
    def limpiar_ventana(self):
        """Limpia todos los widgets de la ventana"""
        for widget in self.root.winfo_children():
            widget.destroy()
    
    def ejecutar(self): 
        """Ejecuta la aplicación"""
        self.root.mainloop()

# Ejecutar la aplicación
if __name__ == "__main__":
    app = InterfazGraficaSCI()
    app.ejecutar()