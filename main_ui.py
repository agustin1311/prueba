"""
HIDS Pro - Monitor de Seguridad Integral
=========================================
Monitor de procesos en tiempo real con verificación de hashes contra
VirusTotal, generación de reportes PDF/CSV y detección de rutas
sospechosas.

Mejoras respecto a la versión original (ver README al final del archivo):
- API key vía variable de entorno (nunca hardcodeada)
- Caché de VirusTotal persistente en disco (evita re-consultar hashes)
- Rate limiting real para la API pública de VT (4 req/min)
- Pool de threads acotado en vez de threads sin límite
- Locks sobre estructuras compartidas (hash_cache / vt_cache)
- cpu_percent() correctamente "cebado" al crear cada Process
- Logging a archivo en vez de `except: pass`
- Filtro de búsqueda por nombre/PID/ruta
- Intervalo de refresco configurable desde la UI
- Exportación a PDF (tabla real) y CSV
- Type hints y docstrings
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import logging
import os
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

# --- 1. Auto-instalación de dependencias ---------------------------------

def instalar_dependencias() -> None:
    paquetes = ["psutil", "requests", "reportlab"]
    for paquete in paquetes:
        try:
            __import__(paquete)
        except ImportError:
            subprocess.check_call([sys.executable, "-m", "pip", "install", paquete])


instalar_dependencias()

import psutil  # noqa: E402
import requests  # noqa: E402
from reportlab.lib.pagesizes import letter  # noqa: E402
from reportlab.lib import colors  # noqa: E402
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer  # noqa: E402
from reportlab.lib.styles import getSampleStyleSheet  # noqa: E402


# --- 2. Configuración ------------------------------------------------------

APP_DIR = Path.home() / ".hids_pro"
APP_DIR.mkdir(exist_ok=True)
LOG_FILE = APP_DIR / "hids_pro.log"
CACHE_FILE = APP_DIR / "vt_cache.json"
IP_CACHE_FILE = APP_DIR / "ip_cache.json"        # veredicto VT por IP remota
SHODAN_CACHE_FILE = APP_DIR / "shodan_cache.json"  # resultado Shodan por IP (consulta manual)

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("HIDSPro")

# La API key NUNCA debe vivir en el código. Orden de búsqueda:
#   1) variable de entorno VT_API_KEY
#   2) archivo local ~/.hids_pro/vt_api_key.txt (permisos restringidos,
#      fuera del repositorio de código y del control de versiones)
#   3) si no existe ninguna, se pide por diálogo la primera vez que se usa
KEY_FILE = APP_DIR / "vt_api_key.txt"
SHODAN_KEY_FILE = APP_DIR / "shodan_api_key.txt"


def obtener_api_key() -> str:
    """Devuelve la API key de VT sin exponerla nunca en el código fuente."""
    env_key = os.getenv("VT_API_KEY", "").strip()
    if env_key:
        return env_key

    if KEY_FILE.exists():
        try:
            return KEY_FILE.read_text(encoding="utf-8").strip()
        except OSError as e:
            logger.warning("No se pudo leer %s: %s", KEY_FILE, e)

    return ""  # se pedirá por diálogo desde la UI (ver configurar_api_key)


def guardar_api_key(nueva_key: str) -> None:
    """Guarda la key en un archivo local fuera del código, con permisos
    restringidos al usuario actual (equivalente a chmod 600 en Unix;
    en Windows queda en el perfil del usuario)."""
    try:
        KEY_FILE.write_text(nueva_key.strip(), encoding="utf-8")
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass  # chmod no aplica igual en Windows, no es crítico
        logger.info("API key de VT actualizada y guardada en %s", KEY_FILE)
    except OSError as e:
        logger.error("No se pudo guardar la API key: %s", e)
        raise


def obtener_shodan_api_key() -> str:
    """Igual que obtener_api_key() pero para Shodan: env var primero,
    luego archivo local. Nunca vive en el código fuente."""
    env_key = os.getenv("SHODAN_API_KEY", "").strip()
    if env_key:
        return env_key

    if SHODAN_KEY_FILE.exists():
        try:
            return SHODAN_KEY_FILE.read_text(encoding="utf-8").strip()
        except OSError as e:
            logger.warning("No se pudo leer %s: %s", SHODAN_KEY_FILE, e)

    return ""  # se pedirá por diálogo desde la UI (ver configurar_shodan_api_key)


def guardar_shodan_api_key(nueva_key: str) -> None:
    """Guarda la key de Shodan en un archivo local con permisos restringidos,
    igual que guardar_api_key() para VT."""
    try:
        SHODAN_KEY_FILE.write_text(nueva_key.strip(), encoding="utf-8")
        try:
            os.chmod(SHODAN_KEY_FILE, 0o600)
        except OSError:
            pass
        logger.info("API key de Shodan actualizada y guardada en %s", SHODAN_KEY_FILE)
    except OSError as e:
        logger.error("No se pudo guardar la API key de Shodan: %s", e)
        raise


API_KEY = obtener_api_key()
HEADERS = {"x-apikey": API_KEY}

# Shodan es opcional: solo se usa para consulta manual bajo demanda (doble-click
# sobre una IP remota), nunca en el bucle automático, porque su cuota gratuita
# es muy limitada. Se lee de env var SHODAN_API_KEY o de ~/.hids_pro/shodan_api_key.txt,
# y también se puede configurar desde la UI (botón "🔑 Configurar Shodan").
SHODAN_API_KEY = obtener_shodan_api_key()

RUTAS_SOSPECHOSAS = [
    p.lower() for p in [os.getenv("TEMP", ""), os.getenv("APPDATA", "")] if p
]

VT_REQUESTS_PER_MINUTE = 4  # límite real de la API pública de VirusTotal
MAX_WORKERS = 4  # threads simultáneos para hashing/consulta VT
AUTO_RETRY_SECONDS = 20  # cada cuánto se reintenta solo verificar hashes pendientes

# Registro de texto plano que se mantiene sincronizado con la tabla en vivo.
REGISTRO_SYNC_PATH = Path(r"C:\Windows-Threat-Monitor\registro_actualizado.txt")
REGISTRO_SYNC_SECONDS = 5  # cada cuánto se reescribe el archivo de registro


# --- 3. Utilidades: rate limiter y caché persistente ------------------------

class RateLimiter:
    """Token bucket sencillo para no exceder VT_REQUESTS_PER_MINUTE."""

    def __init__(self, max_calls: int, period_seconds: float = 60.0):
        self.max_calls = max_calls
        self.period = period_seconds
        self.timestamps: deque[float] = deque()
        self.lock = threading.Lock()

    def acquire(self) -> None:
        with self.lock:
            now = time.monotonic()
            while self.timestamps and now - self.timestamps[0] > self.period:
                self.timestamps.popleft()
            if len(self.timestamps) >= self.max_calls:
                sleep_for = self.period - (now - self.timestamps[0])
                if sleep_for > 0:
                    time.sleep(sleep_for)
            self.timestamps.append(time.monotonic())


import json  # noqa: E402


def cargar_cache_generico(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("No se pudo leer caché %s: %s", path, e)
    return {}


def guardar_cache_generico(path: Path, cache: dict) -> None:
    try:
        path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except OSError as e:
        logger.warning("No se pudo guardar caché %s: %s", path, e)


def cargar_cache_disco() -> dict:
    return cargar_cache_generico(CACHE_FILE)


def guardar_cache_disco(cache: dict) -> None:
    guardar_cache_generico(CACHE_FILE, cache)


def ip_es_publica(ip_str: str) -> bool:
    """Descarta IPs privadas/loopback/multicast/link-local: no tiene sentido
    consultar reputación para 127.0.0.1, 192.168.x.x, etc. — igual que hace
    Portmaster al mostrar solo destinos "salientes" reales."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
        or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified
    )


@dataclass
class ProcesoInfo:
    pid: int
    nombre: str
    cpu: float
    mem: float
    ruta: str
    sospechoso: bool


@dataclass
class ConexionInfo:
    """Una conexión de red saliente/entrante de un proceso, con su
    reputación de IP (consultada contra VirusTotal, con caché y rate-limit,
    igual que se hace con los hashes)."""
    pid: int
    nombre: str
    ip_local: str
    puerto_local: int
    ip_remota: str
    puerto_remoto: int
    estado: str
    reputacion: str = "Analizando..."


class HIDSPro(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("HIDS Pro - Monitor de Seguridad Integral")
        self.geometry("1450x720")

        self.proc_instances: dict[int, psutil.Process] = {}
        self.hash_cache: dict[str, str] = {}          # ruta -> sha256
        self.vt_cache: dict[str, str] = cargar_cache_disco()  # hash -> veredicto
        self.notificados: set[str] = set()

        # -- Red: IP remota -> veredicto VT, y caché de Shodan por IP (consulta manual)
        self.ip_cache: dict[str, str] = cargar_cache_generico(IP_CACHE_FILE)
        self.shodan_cache: dict[str, dict] = cargar_cache_generico(SHODAN_CACHE_FILE)
        self._en_cola_ip: set[str] = set()     # IPs esperando respuesta de VT
        self._ips_notificadas: set[str] = set()  # evita repetir alertas por la misma IP
        self._hay_ip_maliciosa: bool = False

        self._cache_lock = threading.Lock()
        # Mismo limiter para hashes e IPs: la cuota gratuita de VT (4 req/min)
        # es compartida entre TODOS sus endpoints, no una por tipo de consulta.
        self._rate_limiter = RateLimiter(VT_REQUESTS_PER_MINUTE)
        self._executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)
        self._en_proceso: set[str] = set()  # rutas ya encoladas, evita duplicados
        self._en_cola_vt: set[str] = set()  # hashes esperando respuesta de VT
        self._pids_vivos_ultimo_ciclo: set[int] = set()
        self._ultimo_auto_reintento: float = 0.0
        self._ultimo_registro_sync: float = 0.0

        self.solo_sospechosos = tk.BooleanVar()
        self.filtro_texto = tk.StringVar()
        self.intervalo_ms = tk.IntVar(value=2000)

        if not API_KEY:
            logger.warning("VT_API_KEY no configurada. Las consultas a VirusTotal fallarán.")

        self.crear_interfaz()
        self.actualizar_datos()

    # -- UI -------------------------------------------------------------

    # -- Paleta de colores ------------------------------------------------
    COLOR_BG = "#f4f6f8"
    COLOR_HEADER = "#1b2838"
    COLOR_HEADER_ACCENT = "#3ecf8e"
    COLOR_TOOLBAR = "#ffffff"
    COLOR_ACCENT = "#3498db"
    COLOR_SUCCESS = "#27ae60"
    COLOR_SUCCESS_HOVER = "#219150"
    COLOR_INFO = "#2980b9"
    COLOR_INFO_HOVER = "#21618c"
    COLOR_DANGER = "#c0392b"
    COLOR_DANGER_HOVER = "#992d22"
    COLOR_PURPLE = "#8e44ad"
    COLOR_PURPLE_HOVER = "#702d87"
    COLOR_TEXT = "#2c3e50"
    FONT_UI = ("Segoe UI", 10)
    FONT_UI_BOLD = ("Segoe UI", 10, "bold")

    def _crear_menu(self) -> None:
        """Barra de menú nativa: agrupa todas las acciones que antes eran
        botones sueltos (exportar, verificar, configurar claves, terminar
        proceso), dejando la barra de herramientas solo con filtros y
        el estado de las API keys."""
        menu_bar = tk.Menu(self)

        # -- ☰ Menú: acciones sobre procesos y verificación ------------------
        menu_principal = tk.Menu(menu_bar, tearoff=0)
        menu_principal.add_command(label="⛔ Terminar Proceso Seleccionado", command=self.terminar_proceso)
        menu_principal.add_separator()
        menu_principal.add_command(label="✔ Verificar Hashes Pendientes", command=self._reanalizar_pendientes)
        menu_principal.add_command(label="🔎 Verificar IPs Pendientes", command=self._reanalizar_ips_pendientes)
        menu_principal.add_separator()
        menu_principal.add_command(label="🚪 Salir", command=self.destroy)
        menu_bar.add_cascade(label="☰ Menú", menu=menu_principal)

        # -- 📁 Exportar: reportes -------------------------------------------
        menu_exportar = tk.Menu(menu_bar, tearoff=0)
        menu_exportar.add_command(label="📄 Exportar PDF", command=self.generar_reporte_pdf)
        menu_exportar.add_command(label="📊 Exportar CSV", command=self.generar_reporte_csv)
        menu_bar.add_cascade(label="📁 Exportar", menu=menu_exportar)

        # -- ⚙ Configuración: claves de API ----------------------------------
        menu_config = tk.Menu(menu_bar, tearoff=0)
        menu_config.add_command(label="🔑 Configurar API Key de VirusTotal", command=self.configurar_api_key)
        menu_config.add_command(label="🛰 Configurar API Key de Shodan", command=self.configurar_shodan_api_key)
        menu_bar.add_cascade(label="⚙ Configuración", menu=menu_config)

        # -- 👁 Ver: filtros rápidos ------------------------------------------
        menu_ver = tk.Menu(menu_bar, tearoff=0)
        menu_ver.add_checkbutton(label="Mostrar solo procesos sospechosos", variable=self.solo_sospechosos)
        menu_bar.add_cascade(label="👁 Ver", menu=menu_ver)

        self.config(menu=menu_bar)

    def crear_interfaz(self) -> None:
        self.configure(bg=self.COLOR_BG)
        self._configurar_estilos_ttk()
        self._crear_menu()

        # -- Header con logo y pulso de "monitoreo en vivo" -----------------
        header = tk.Frame(self, bg=self.COLOR_HEADER, height=56)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        tk.Label(
            header, text="🛡️  HIDS Pro", font=("Segoe UI", 15, "bold"),
            bg=self.COLOR_HEADER, fg="white",
        ).pack(side="left", padx=(16, 4), pady=8)
        tk.Label(
            header, text="Monitor de Seguridad en Tiempo Real", font=("Segoe UI", 9),
            bg=self.COLOR_HEADER, fg="#9fb3c8",
        ).pack(side="left", padx=(0, 10))

        self._pulso_canvas = tk.Canvas(header, width=14, height=14, bg=self.COLOR_HEADER, highlightthickness=0)
        self._pulso_canvas.pack(side="left", padx=(20, 4))
        self._pulso_dot = self._pulso_canvas.create_oval(2, 2, 12, 12, fill=self.COLOR_HEADER_ACCENT, outline="")
        self._pulso_radio = 0.0
        self._pulso_creciendo = True

        self._monitor_label = tk.Label(
            header, text="Monitoreando...", font=("Segoe UI", 9, "bold"),
            bg=self.COLOR_HEADER, fg=self.COLOR_HEADER_ACCENT,
        )
        self._monitor_label.pack(side="left")

        self.reloj_label = tk.Label(
            header, text="", font=("Segoe UI", 9), bg=self.COLOR_HEADER, fg="#9fb3c8",
        )
        self.reloj_label.pack(side="right", padx=16)

        # -- Barra de herramientas: solo filtros + estado de las API keys -----
        # (las acciones — exportar, verificar, configurar claves, terminar
        # proceso — viven ahora en la barra de menú de arriba, ver _crear_menu)
        barra = tk.Frame(self, bg=self.COLOR_TOOLBAR, pady=8)
        barra.pack(fill="x", padx=0, pady=0)
        tk.Frame(self, bg="#dfe4ea", height=1).pack(fill="x")  # línea separadora

        interior = tk.Frame(barra, bg=self.COLOR_TOOLBAR)
        interior.pack(fill="x", padx=14)

        tk.Checkbutton(
            interior, text="Solo Sospechosos", variable=self.solo_sospechosos,
            bg=self.COLOR_TOOLBAR, font=self.FONT_UI, activebackground=self.COLOR_TOOLBAR,
        ).pack(side="left", padx=(0, 14))

        tk.Label(interior, text="🔍 Buscar:", bg=self.COLOR_TOOLBAR, font=self.FONT_UI).pack(side="left", padx=(0, 4))
        buscador = tk.Entry(interior, textvariable=self.filtro_texto, width=22, font=self.FONT_UI,
                             relief="solid", bd=1, highlightthickness=1,
                             highlightbackground="#dfe4ea", highlightcolor=self.COLOR_ACCENT)
        buscador.pack(side="left", ipady=3, padx=(0, 14))

        tk.Label(interior, text="⏱ Refresco (ms):", bg=self.COLOR_TOOLBAR, font=self.FONT_UI).pack(side="left", padx=(0, 4))
        tk.Spinbox(
            interior, from_=1000, to=10000, increment=500, width=6,
            textvariable=self.intervalo_ms, font=self.FONT_UI, relief="solid", bd=1,
        ).pack(side="left", padx=(0, 14))

        # -- Estado de las dos API keys, siempre visible a la derecha --------
        self.shodan_key_label = tk.Label(interior, bg=self.COLOR_TOOLBAR, font=self.FONT_UI_BOLD)
        self.shodan_key_label.pack(side="right", padx=10)
        self.api_key_label = tk.Label(interior, bg=self.COLOR_TOOLBAR, font=self.FONT_UI_BOLD)
        self.api_key_label.pack(side="right", padx=10)
        self._actualizar_estado_api_key()
        self._actualizar_estado_shodan_key()

        # -- Tabla (panel dividido: procesos arriba, red abajo) ----------------
        paneles = ttk.PanedWindow(self, orient=tk.VERTICAL)
        paneles.pack(expand=True, fill='both', padx=14, pady=(10, 4))

        contenedor_tabla = tk.Frame(paneles, bg=self.COLOR_BG)
        paneles.add(contenedor_tabla, weight=3)

        cols = ('PID', 'Nombre', 'CPU %', 'Memoria (MB)', 'Hash (SHA256)', 'Veredicto VT', 'Ruta')
        self.tree = ttk.Treeview(contenedor_tabla, columns=cols, show='headings', style="HIDS.Treeview")
        for col in cols:
            self.tree.heading(col, text=col, command=lambda c=col: self._ordenar_por(c))
            self.tree.column(col, width=130 if col != 'Ruta' else 260)
        scrollbar = ttk.Scrollbar(contenedor_tabla, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", expand=True, fill='both')
        scrollbar.pack(side="right", fill="y")

        self.tree.tag_configure('sospechoso', background='#ffe6b3')
        self.tree.tag_configure('malicioso_a', background='#ff6b6b')
        self.tree.tag_configure('malicioso_b', background='#e74c3c')

        # Clic derecho: selecciona la fila bajo el cursor y muestra el menú
        # contextual (Terminar Proceso, Copiar Hash, Ver Detalles...).
        self._menu_contextual_proceso = tk.Menu(self, tearoff=0)
        self._menu_contextual_proceso.add_command(
            label="⛔ Terminar Proceso", command=self.terminar_proceso,
        )
        self._menu_contextual_proceso.add_command(
            label="📋 Copiar Hash (SHA256)", command=self._copiar_hash_seleccionado,
        )
        self._menu_contextual_proceso.add_command(
            label="📋 Copiar Ruta", command=self._copiar_ruta_seleccionada,
        )
        self._menu_contextual_proceso.add_separator()
        self._menu_contextual_proceso.add_command(
            label="ℹ Ver Detalles del Proceso", command=self._mostrar_detalles_proceso,
        )
        self.tree.bind("<Button-3>", self._mostrar_menu_contextual_proceso)

        # -- Tabla de conexiones de red activas (estilo Portmaster/Shodan) ----
        contenedor_red = tk.Frame(paneles, bg=self.COLOR_BG)
        paneles.add(contenedor_red, weight=2)

        cabecera_red = tk.Frame(contenedor_red, bg=self.COLOR_BG)
        cabecera_red.pack(fill="x")
        tk.Label(
            cabecera_red, text="🌐 Conexiones de Red Activas (doble clic en una IP = consulta Shodan)",
            bg=self.COLOR_BG, fg=self.COLOR_TEXT, font=self.FONT_UI_BOLD,
        ).pack(side="left", pady=(0, 4))

        cols_net = ('PID', 'Proceso', 'IP Local', 'Puerto L.', 'IP Remota', 'Puerto R.', 'Estado', 'Reputación IP')
        self.tree_conexiones = ttk.Treeview(contenedor_red, columns=cols_net, show='headings', style="HIDS.Treeview")
        anchos = {'PID': 70, 'Proceso': 140, 'IP Local': 110, 'Puerto L.': 70,
                  'IP Remota': 130, 'Puerto R.': 70, 'Estado': 90, 'Reputación IP': 160}
        for col in cols_net:
            self.tree_conexiones.heading(col, text=col)
            self.tree_conexiones.column(col, width=anchos.get(col, 110))
        scrollbar_red = ttk.Scrollbar(contenedor_red, orient="vertical", command=self.tree_conexiones.yview)
        self.tree_conexiones.configure(yscrollcommand=scrollbar_red.set)
        self.tree_conexiones.pack(side="left", expand=True, fill='both')
        scrollbar_red.pack(side="right", fill="y")

        self.tree_conexiones.tag_configure('ip_maliciosa', background='#ff6b6b')
        self.tree_conexiones.tag_configure('ip_maliciosa_b', background='#e74c3c')
        self.tree_conexiones.bind("<Double-1>", self._on_doble_click_conexion)

        # -- Barra de estado con progreso animado ------------------------------
        pie = tk.Frame(self, bg=self.COLOR_TOOLBAR)
        pie.pack(side=tk.BOTTOM, fill="x")
        tk.Frame(self, bg="#dfe4ea", height=1).pack(side=tk.BOTTOM, fill="x")

        self.status_bar = tk.Label(
            pie, text="Iniciando escaneo del sistema...", bg=self.COLOR_TOOLBAR,
            fg=self.COLOR_TEXT, font=self.FONT_UI, anchor=tk.W,
        )
        self.status_bar.pack(side="left", padx=12, pady=6)

        self.progreso_ciclo = ttk.Progressbar(
            pie, style="HIDS.Horizontal.TProgressbar", orient="horizontal",
            mode="determinate", length=160, maximum=100,
        )
        self.progreso_ciclo.pack(side="right", padx=12, pady=6)
        tk.Label(pie, text="próximo escaneo", bg=self.COLOR_TOOLBAR, fg="#95a5a6",
                 font=("Segoe UI", 8)).pack(side="right")

        self._sort_state: dict[str, bool] = {}
        self._hay_malicioso = False
        self._parpadeo_estado = False

        self._animar_pulso()
        self._animar_parpadeo_malicioso()
        self._tick_reloj()

    def _configurar_estilos_ttk(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(
            "HIDS.Treeview", background="white", fieldbackground="white",
            foreground=self.COLOR_TEXT, rowheight=26, font=self.FONT_UI, borderwidth=0,
        )
        style.configure(
            "HIDS.Treeview.Heading", background=self.COLOR_HEADER, foreground="white",
            font=self.FONT_UI_BOLD, relief="flat", padding=6,
        )
        style.map("HIDS.Treeview.Heading", background=[("active", "#26364a")])
        style.map("HIDS.Treeview", background=[("selected", self.COLOR_ACCENT)], foreground=[("selected", "white")])

        style.configure(
            "HIDS.Horizontal.TProgressbar", troughcolor="#ecf0f1",
            background=self.COLOR_HEADER_ACCENT, bordercolor="#ecf0f1",
            lightcolor=self.COLOR_HEADER_ACCENT, darkcolor=self.COLOR_HEADER_ACCENT,
        )

    def _boton(self, parent, texto, comando, color, color_hover, fg="white"):
        """Crea un botón plano con efecto hover (más animado que el tk.Button plano)."""
        btn = tk.Button(
            parent, text=texto, command=comando, bg=color, fg=fg,
            font=self.FONT_UI_BOLD, relief="flat", bd=0, padx=12, pady=6,
            activebackground=color_hover, activeforeground=fg, cursor="hand2",
        )
        btn.bind("<Enter>", lambda e: btn.config(bg=color_hover))
        btn.bind("<Leave>", lambda e: btn.config(bg=color))
        return btn

    # -- Animaciones ---------------------------------------------------------

    def _animar_pulso(self) -> None:
        """Punto verde en el header que 'respira' para indicar monitoreo activo."""
        paso = 0.08
        if self._pulso_creciendo:
            self._pulso_radio += paso
            if self._pulso_radio >= 1.0:
                self._pulso_creciendo = False
        else:
            self._pulso_radio -= paso
            if self._pulso_radio <= 0.0:
                self._pulso_creciendo = True

        color = self.COLOR_HEADER_ACCENT if self._pulso_radio > 0.5 else "#2c7a58"
        try:
            self._pulso_canvas.itemconfig(self._pulso_dot, fill=color)
        except tk.TclError:
            return  # ventana cerrada
        self.after(120, self._animar_pulso)

    def _animar_parpadeo_malicioso(self) -> None:
        """Alterna el tono de rojo de las filas maliciosas (por hash y por IP)
        para que salten a la vista en ambas tablas."""
        try:
            if self._hay_malicioso:
                self._parpadeo_estado = not self._parpadeo_estado
                for item in self.tree.get_children():
                    if self.tree.item(item, "tags") and "malicioso_a" in self.tree.item(item, "tags") \
                            or "malicioso_b" in self.tree.item(item, "tags"):
                        nueva_tag = "malicioso_a" if self._parpadeo_estado else "malicioso_b"
                        self.tree.item(item, tags=(nueva_tag,))
            if self._hay_ip_maliciosa:
                self._parpadeo_estado = not self._parpadeo_estado if not self._hay_malicioso else self._parpadeo_estado
                for item in self.tree_conexiones.get_children():
                    tags = self.tree_conexiones.item(item, "tags")
                    if tags and ("ip_maliciosa" in tags or "ip_maliciosa_b" in tags):
                        nueva_tag = "ip_maliciosa" if self._parpadeo_estado else "ip_maliciosa_b"
                        self.tree_conexiones.item(item, tags=(nueva_tag,))
        except tk.TclError:
            return
        self.after(500, self._animar_parpadeo_malicioso)

    def _tick_reloj(self) -> None:
        try:
            self.reloj_label.config(text=time.strftime("%H:%M:%S"))
        except tk.TclError:
            return
        self.after(1000, self._tick_reloj)

    def _reanalizar_pendientes(self, silencioso: bool = False) -> None:
        """Re-consulta en VirusTotal los hashes que quedaron sin analizar
        (por falta de API key, timeout, error de conexión, etc.).

        silencioso=True se usa para el reintento automático de fondo:
        no muestra diálogos, solo actualiza la barra de estado.
        """
        if not API_KEY:
            if not silencioso:
                messagebox.showwarning(
                    "Sin API Key", "Configura tu API key de VirusTotal antes de verificar."
                )
            return

        with self._cache_lock:
            pendientes = [
                (ruta, h) for ruta, h in self.hash_cache.items()
                if self.vt_cache.get(h) in (
                    None, "Sin API key", "Error API", "Timeout",
                    "Sin conexión", "API key inválida", "Límite API alcanzado",
                )
                and h not in self._en_cola_vt
            ]
            for _, h in pendientes:
                self.vt_cache.pop(h, None)  # forzar que se vuelva a consultar
                self._en_cola_vt.add(h)

        if not pendientes:
            if not silencioso:
                self.status_bar.config(text="No hay hashes pendientes por re-analizar.")
            return

        self.status_bar.config(
            text=f"Verificando {len(pendientes)} hash(es) con VirusTotal "
                 f"(límite gratuito: {VT_REQUESTS_PER_MINUTE}/min, puede tardar unos minutos)..."
        )
        for ruta, h in pendientes:
            nombre = os.path.basename(ruta) or ruta
            self._executor.submit(self.analizar_hash_vt, h, nombre)

    def _actualizar_estado_api_key(self) -> None:
        if API_KEY:
            enmascarada = f"{API_KEY[:4]}...{API_KEY[-4:]}"
            self.api_key_label.config(text=f"✓ API Key: {enmascarada}", fg="#27ae60")
        else:
            self.api_key_label.config(text="⚠ VT_API_KEY no configurada", fg="#c0392b")

    def configurar_api_key(self) -> None:
        """Pide la API key por diálogo (nunca queda en el código fuente) y
        la guarda en un archivo local con permisos restringidos."""
        global API_KEY, HEADERS
        nueva_key = simpledialog.askstring(
            "Configurar API Key de VirusTotal",
            "Pega tu API key de VirusTotal (no se mostrará en texto plano):",
            show="*",
            parent=self,
        )
        if not nueva_key or not nueva_key.strip():
            return
        try:
            guardar_api_key(nueva_key)
        except OSError as e:
            messagebox.showerror("Error", f"No se pudo guardar la key: {e}")
            return

        API_KEY = nueva_key.strip()
        HEADERS = {"x-apikey": API_KEY}
        self._actualizar_estado_api_key()
        self._reanalizar_pendientes()
        messagebox.showinfo(
            "Listo",
            f"API key guardada en {KEY_FILE}.\n"
            "Recuerda que ese archivo NO debe compartirse ni subirse a git.\n\n"
            "Ya se están re-analizando con VirusTotal los hashes pendientes.",
        )

    def _actualizar_estado_shodan_key(self) -> None:
        if SHODAN_API_KEY:
            enmascarada = f"{SHODAN_API_KEY[:4]}...{SHODAN_API_KEY[-4:]}" if len(SHODAN_API_KEY) > 8 else "****"
            self.shodan_key_label.config(text=f"✓ Shodan Key: {enmascarada}", fg="#27ae60")
        else:
            self.shodan_key_label.config(text="⚠ Shodan sin configurar", fg="#c0392b")

    def configurar_shodan_api_key(self) -> None:
        """Igual que configurar_api_key() pero para Shodan: la key nunca
        queda en el código, se guarda en un archivo local con permisos
        restringidos, y actualiza el estado global usado por consultar_shodan()."""
        global SHODAN_API_KEY
        nueva_key = simpledialog.askstring(
            "Configurar API Key de Shodan",
            "Pega tu API key de Shodan (no se mostrará en texto plano).\n"
            "Puedes obtener una gratuita en https://www.shodan.io :",
            show="*",
            parent=self,
        )
        if not nueva_key or not nueva_key.strip():
            return
        try:
            guardar_shodan_api_key(nueva_key)
        except OSError as e:
            messagebox.showerror("Error", f"No se pudo guardar la key: {e}")
            return

        SHODAN_API_KEY = nueva_key.strip()
        self._actualizar_estado_shodan_key()
        messagebox.showinfo(
            "Listo",
            f"API key de Shodan guardada en {SHODAN_KEY_FILE}.\n"
            "Recuerda que ese archivo NO debe compartirse ni subirse a git.\n\n"
            "Ya puedes hacer doble clic sobre cualquier IP remota en la tabla\n"
            "de 'Conexiones de Red Activas' para consultar su huella en Shodan.",
        )

    def _reanalizar_ips_pendientes(self) -> None:
        """Re-consulta en VirusTotal las IPs que quedaron sin analizar
        (por falta de API key, timeout, error de conexión, etc.), igual que
        _reanalizar_pendientes() hace con los hashes."""
        if not API_KEY:
            messagebox.showwarning(
                "Sin API Key", "Configura tu API key de VirusTotal antes de verificar IPs."
            )
            return

        with self._cache_lock:
            pendientes = [
                ip for ip, veredicto in self.ip_cache.items()
                if veredicto in (
                    "Sin API key", "Error API", "Timeout",
                    "Sin conexión", "API key inválida", "Límite API alcanzado",
                )
                and ip not in self._en_cola_ip
            ]
            for ip in pendientes:
                self.ip_cache.pop(ip, None)  # forzar que se vuelva a consultar

        if not pendientes:
            messagebox.showinfo("Info", "No hay IPs pendientes de re-verificación.")
            return

        for ip in pendientes:
            with self._cache_lock:
                self._en_cola_ip.add(ip)
            self._executor.submit(self.analizar_ip_vt, ip, "(reintento manual)")

        messagebox.showinfo("En proceso", f"Reintentando verificación de {len(pendientes)} IP(s)...")


    def _escribir_registro_sincronizado(self, filas: list[tuple]) -> None:
        """Reescribe registro_actualizado.txt con el estado actual de la
        tabla, de forma atómica (escribe a un archivo temporal y luego
        reemplaza), para que quede siempre sincronizado con el programa.
        Las filas se agrupan por categoría de veredicto: Malicioso,
        En cola/pendiente, Seguro, y Otros."""
        try:
            REGISTRO_SYNC_PATH.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = REGISTRO_SYNC_PATH.with_suffix(".tmp")

            grupos = self._agrupar_por_veredicto(filas)

            lineas = [
                "HIDS Pro - Registro sincronizado",
                f"Última actualización: {time.strftime('%Y-%m-%d %H:%M:%S')}",
                f"Procesos listados: {len(filas)}",
            ]
            for titulo, items in grupos:
                if not items:
                    continue
                lineas.append("")
                lineas.append(f"=== {titulo} ({len(items)}) ===")
                lineas.append("-" * 100)
                lineas.append(f"{'PID':<8}{'Nombre':<22}{'CPU %':<8}{'Mem (MB)':<10}{'Hash':<12}{'Veredicto':<18}Ruta")
                lineas.append("-" * 100)
                for pid, nombre, cpu, mem, f_hash, veredicto, ruta in items:
                    lineas.append(
                        f"{pid:<8}{str(nombre)[:20]:<22}{cpu:<8}{mem:<10}{str(f_hash)[:10]:<12}{str(veredicto)[:16]:<18}{ruta}"
                    )

            tmp_path.write_text("\n".join(lineas), encoding="utf-8")
            os.replace(tmp_path, REGISTRO_SYNC_PATH)
        except OSError as e:
            logger.warning("No se pudo escribir el registro sincronizado: %s", e)

    @staticmethod
    def _agrupar_por_veredicto(filas: list[tuple]) -> list[tuple[str, list[tuple]]]:
        """Clasifica filas (pid, nombre, cpu, mem, hash, veredicto, ruta)
        en 4 categorías, en orden de prioridad: Malicioso primero (lo más
        urgente), luego pendientes, luego seguros, luego el resto."""
        malicioso, en_cola, seguro, otros = [], [], [], []
        for fila in filas:
            veredicto = str(fila[5])
            if veredicto == "MALICIOSO":
                malicioso.append(fila)
            elif veredicto in ("SEGURO",):
                seguro.append(fila)
            elif "cola" in veredicto.lower() or veredicto in ("Analizando...", "Calculando..."):
                en_cola.append(fila)
            else:
                otros.append(fila)
        return [
            ("MALICIOSO", malicioso),
            ("EN COLA / PENDIENTE DE VERIFICAR", en_cola),
            ("SEGURO", seguro),
            ("OTROS (no indexado, sin API key, error, etc.)", otros),
        ]

    @staticmethod
    def _agrupar_conexiones_por_reputacion(filas: list[tuple]) -> list[tuple[str, list[tuple]]]:
        """Igual que _agrupar_por_veredicto pero para la tabla de red:
        (pid, proceso, ip_local, puerto_local, ip_remota, puerto_remoto, estado, reputación)."""
        maliciosa, en_cola, limpia, otros = [], [], [], []
        for fila in filas:
            reputacion = str(fila[7])
            if "MALICIOSA" in reputacion:
                maliciosa.append(fila)
            elif reputacion.startswith("Limpia"):
                limpia.append(fila)
            elif reputacion in ("Analizando...",) or "cola" in reputacion.lower():
                en_cola.append(fila)
            else:
                otros.append(fila)
        return [
            ("IP MALICIOSA", maliciosa),
            ("EN COLA / PENDIENTE DE VERIFICAR", en_cola),
            ("LIMPIA", limpia),
            ("OTROS (no indexada, sin API key, error, etc.)", otros),
        ]

    def _ordenar_por(self, col: str) -> None:
        items = [(self.tree.set(k, col), k) for k in self.tree.get_children("")]
        reverse = self._sort_state.get(col, False)
        try:
            items.sort(key=lambda t: float(str(t[0]).replace("%", "").replace(" MB", "")), reverse=reverse)
        except ValueError:
            items.sort(key=lambda t: t[0], reverse=reverse)
        for index, (_, k) in enumerate(items):
            self.tree.move(k, "", index)
        self._sort_state[col] = not reverse

    # -- Reportes ---------------------------------------------------------

    def generar_reporte_pdf(self) -> None:
        path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF files", "*.pdf")])
        if not path:
            return
        try:
            doc = SimpleDocTemplate(path, pagesize=letter)
            styles = getSampleStyleSheet()
            elementos = [
                Paragraph("Informe de Seguridad: HIDS Pro", styles["Title"]),
                Paragraph(time.strftime("Generado: %Y-%m-%d %H:%M:%S"), styles["Normal"]),
                Spacer(1, 12),
            ]

            # -- Sección 1: procesos + veredicto de hash ----------------------
            elementos.append(Paragraph("Procesos y Verificación de Hashes (VirusTotal)", styles["Heading1"]))
            elementos.append(Spacer(1, 6))

            filas = []
            for item in self.tree.get_children():
                v = self.tree.item(item)['values']
                filas.append((str(v[0]), str(v[1]), str(v[2]), str(v[3]), str(v[4]), str(v[5]), str(v[6])[:40]))

            grupos = self._agrupar_por_veredicto(filas)
            color_encabezado = {
                "MALICIOSO": colors.HexColor("#c0392b"),
                "EN COLA / PENDIENTE DE VERIFICAR": colors.HexColor("#e67e22"),
                "SEGURO": colors.HexColor("#27ae60"),
                "OTROS (no indexado, sin API key, error, etc.)": colors.HexColor("#7f8c8d"),
            }

            if filas:
                for titulo, items in grupos:
                    if not items:
                        continue
                    elementos.append(Paragraph(f"{titulo} — {len(items)} proceso(s)", styles["Heading2"]))
                    elementos.append(Spacer(1, 4))

                    data = [["PID", "Proceso", "CPU %", "Mem (MB)", "Hash", "Veredicto", "Ruta"]] + [list(f) for f in items]
                    tabla = Table(data, repeatRows=1)
                    tabla.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), color_encabezado.get(titulo, colors.HexColor("#2c3e50"))),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, -1), 7),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f2f2")]),
                    ]))
                    elementos.append(tabla)
                    elementos.append(Spacer(1, 16))
            else:
                elementos.append(Paragraph("No hay procesos en la tabla actual.", styles["Normal"]))
                elementos.append(Spacer(1, 16))

            # -- Sección 2: conexiones de red + reputación de IP (VirusTotal) --
            elementos.append(Paragraph("Conexiones de Red Activas y Reputación de IP (VirusTotal)", styles["Heading1"]))
            elementos.append(Spacer(1, 6))

            filas_red = [tuple(str(v) for v in self.tree_conexiones.item(item)['values'])
                         for item in self.tree_conexiones.get_children()]

            color_encabezado_red = {
                "IP MALICIOSA": colors.HexColor("#c0392b"),
                "EN COLA / PENDIENTE DE VERIFICAR": colors.HexColor("#e67e22"),
                "LIMPIA": colors.HexColor("#27ae60"),
                "OTROS (no indexada, sin API key, error, etc.)": colors.HexColor("#7f8c8d"),
            }

            if filas_red:
                for titulo, items in self._agrupar_conexiones_por_reputacion(filas_red):
                    if not items:
                        continue
                    elementos.append(Paragraph(f"{titulo} — {len(items)} conexión(es)", styles["Heading2"]))
                    elementos.append(Spacer(1, 4))

                    data = [["PID", "Proceso", "IP Local", "Puerto L.", "IP Remota", "Puerto R.", "Estado", "Reputación IP"]] \
                        + [list(f) for f in items]
                    tabla_red = Table(data, repeatRows=1)
                    tabla_red.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), color_encabezado_red.get(titulo, colors.HexColor("#2c3e50"))),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, -1), 7),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f2f2")]),
                    ]))
                    elementos.append(tabla_red)
                    elementos.append(Spacer(1, 16))
            else:
                elementos.append(Paragraph("No hay conexiones de red activas en este momento.", styles["Normal"]))

            doc.build(elementos)
            messagebox.showinfo("Éxito", "Informe PDF generado (incluye procesos y conexiones de red).")
        except Exception as e:
            logger.exception("Error generando PDF")
            messagebox.showerror("Error", f"No se pudo generar el PDF: {e}")

    def generar_reporte_csv(self) -> None:
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)

                writer.writerow(["=== PROCESOS Y VERIFICACIÓN DE HASHES (VirusTotal) ==="])
                writer.writerow(['PID', 'Nombre', 'CPU %', 'Memoria (MB)', 'Hash (SHA256)', 'Veredicto VT', 'Ruta'])
                for item in self.tree.get_children():
                    writer.writerow(self.tree.item(item)['values'])

                writer.writerow([])  # línea en blanco como separador entre secciones
                writer.writerow(["=== CONEXIONES DE RED ACTIVAS Y REPUTACIÓN DE IP (VirusTotal) ==="])
                writer.writerow(['PID', 'Proceso', 'IP Local', 'Puerto Local', 'IP Remota',
                                  'Puerto Remoto', 'Estado', 'Reputación IP'])
                for item in self.tree_conexiones.get_children():
                    writer.writerow(self.tree_conexiones.item(item)['values'])

            messagebox.showinfo("Éxito", "Informe CSV generado (incluye procesos y conexiones de red).")
        except OSError as e:
            logger.exception("Error generando CSV")
            messagebox.showerror("Error", f"No se pudo generar el CSV: {e}")

    # -- VirusTotal ---------------------------------------------------------

    def analizar_hash_vt(self, file_hash: str, nombre_proc: str) -> None:
        try:
            self._analizar_hash_vt_interno(file_hash, nombre_proc)
        finally:
            with self._cache_lock:
                self._en_cola_vt.discard(file_hash)

    def _analizar_hash_vt_interno(self, file_hash: str, nombre_proc: str) -> None:
        with self._cache_lock:
            if file_hash in self.vt_cache:
                return

        if not API_KEY:
            with self._cache_lock:
                self.vt_cache[file_hash] = "Sin API key"
            return

        self._rate_limiter.acquire()
        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            resp = requests.get(url, headers=HEADERS, timeout=10)
            if resp.status_code == 200:
                stats = resp.json()['data']['attributes']['last_analysis_stats']
                es_malicioso = stats['malicious'] > 0
                veredicto = "MALICIOSO" if es_malicioso else "SEGURO"
                if es_malicioso and nombre_proc not in self.notificados:
                    self.notificados.add(nombre_proc)
                    self.after(0, lambda: messagebox.showwarning(
                        "¡ALERTA!", f"Proceso potencialmente malicioso: {nombre_proc}"
                    ))
            elif resp.status_code == 404:
                veredicto = "No indexado"
            elif resp.status_code == 429:
                veredicto = "Límite API alcanzado"
                logger.warning("VT rate limit alcanzado (429) para hash %s", file_hash)
            elif resp.status_code in (401, 403):
                veredicto = "API key inválida"
                logger.error("VT rechazó la API key (status %s)", resp.status_code)
            else:
                veredicto = f"Error HTTP {resp.status_code}"
        except requests.exceptions.Timeout:
            veredicto = "Timeout"
            logger.warning("Timeout consultando VT para %s", nombre_proc)
        except requests.exceptions.ConnectionError:
            veredicto = "Sin conexión"
            logger.warning("Sin conexión al consultar VT para %s", nombre_proc)
        except (KeyError, ValueError) as e:
            veredicto = "Respuesta inesperada"
            logger.warning("Respuesta VT inesperada para %s: %s", nombre_proc, e)

        with self._cache_lock:
            self.vt_cache[file_hash] = veredicto
            guardar_cache_disco(self.vt_cache)

    def procesar_seguridad(self, ruta: str, nombre: str) -> None:
        try:
            sha256 = hashlib.sha256()
            with open(ruta, "rb") as f:
                for block in iter(lambda: f.read(65536), b""):
                    sha256.update(block)
            f_hash = sha256.hexdigest()
            with self._cache_lock:
                self.hash_cache[ruta] = f_hash
            self.analizar_hash_vt(f_hash, nombre)
        except (OSError, PermissionError) as e:
            logger.info("No se pudo leer %s: %s", ruta, e)
        finally:
            with self._cache_lock:
                self._en_proceso.discard(ruta)

    # -- Red: conexiones por proceso + reputación de IP ------------------

    def _recolectar_conexiones(self, nombres_por_pid: dict[int, str]) -> list[ConexionInfo]:
        """Una sola llamada a psutil.net_connections() trae TODOS los sockets
        del sistema con su PID asociado (equivalente a lo que muestra
        Portmaster por conexión, o `netstat -ano` + `tasklist`), evitando
        una consulta por proceso. Requiere permisos de administrador/root
        para ver los sockets de otros usuarios; si no los hay, psutil
        simplemente devuelve solo los propios."""
        conexiones: list[ConexionInfo] = []
        try:
            crudas = psutil.net_connections(kind='inet')
        except (psutil.AccessDenied, OSError) as e:
            logger.warning("No se pudo listar conexiones de red: %s", e)
            return conexiones

        for c in crudas:
            if not c.raddr or not c.pid:
                continue
            ip_remota, puerto_remoto = c.raddr.ip, c.raddr.port
            if not ip_es_publica(ip_remota):
                continue  # descarta LAN/loopback/multicast: no aporta nada consultarlas
            ip_local, puerto_local = (c.laddr.ip, c.laddr.port) if c.laddr else ("", 0)
            nombre = nombres_por_pid.get(c.pid, "?")
            estado = getattr(c, "status", "")

            with self._cache_lock:
                reputacion = self.ip_cache.get(ip_remota, "Analizando...")
                ya_encolada = ip_remota in self._en_cola_ip

            conexiones.append(ConexionInfo(
                c.pid, nombre, ip_local, puerto_local, ip_remota, puerto_remoto, estado, reputacion,
            ))

            if reputacion == "Analizando..." and not ya_encolada:
                with self._cache_lock:
                    self._en_cola_ip.add(ip_remota)
                self._executor.submit(self.analizar_ip_vt, ip_remota, nombre)

        return conexiones

    def analizar_ip_vt(self, ip: str, nombre_proc: str) -> None:
        try:
            self._analizar_ip_vt_interno(ip, nombre_proc)
        finally:
            with self._cache_lock:
                self._en_cola_ip.discard(ip)

    def _analizar_ip_vt_interno(self, ip: str, nombre_proc: str) -> None:
        with self._cache_lock:
            if ip in self.ip_cache:
                return

        if not API_KEY:
            with self._cache_lock:
                self.ip_cache[ip] = "Sin API key"
            return

        self._rate_limiter.acquire()  # cuota compartida con la verificación de hashes
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            resp = requests.get(url, headers=HEADERS, timeout=10)
            if resp.status_code == 200:
                attrs = resp.json()["data"]["attributes"]
                stats = attrs.get("last_analysis_stats", {})
                pais = attrs.get("country", "")
                es_maliciosa = stats.get("malicious", 0) > 0
                base = "MALICIOSA" if es_maliciosa else "Limpia"
                veredicto = f"{base} ({pais})" if pais else base
                if es_maliciosa and ip not in self._ips_notificadas:
                    self._ips_notificadas.add(ip)
                    self.after(0, lambda: messagebox.showwarning(
                        "¡ALERTA DE RED!",
                        f"El proceso '{nombre_proc}' tiene una conexión activa hacia\n"
                        f"la IP {ip}, reportada como maliciosa en VirusTotal."
                    ))
            elif resp.status_code == 404:
                veredicto = "No indexada"
            elif resp.status_code == 429:
                veredicto = "Límite API alcanzado"
                logger.warning("VT rate limit alcanzado (429) para IP %s", ip)
            elif resp.status_code in (401, 403):
                veredicto = "API key inválida"
            else:
                veredicto = f"Error HTTP {resp.status_code}"
        except requests.exceptions.Timeout:
            veredicto = "Timeout"
        except requests.exceptions.ConnectionError:
            veredicto = "Sin conexión"
        except (KeyError, ValueError) as e:
            veredicto = "Respuesta inesperada"
            logger.warning("Respuesta VT (IP) inesperada para %s: %s", ip, e)

        with self._cache_lock:
            self.ip_cache[ip] = veredicto
            guardar_cache_generico(IP_CACHE_FILE, self.ip_cache)

    def _actualizar_tabla_conexiones(self, conexiones: list[ConexionInfo]) -> None:
        self.tree_conexiones.delete(*self.tree_conexiones.get_children())
        hay_ip_maliciosa = False
        for c in conexiones:
            tag = ()
            if "MALICIOSA" in c.reputacion:
                tag = ('ip_maliciosa',)
                hay_ip_maliciosa = True
            self.tree_conexiones.insert(
                "", "end",
                values=(c.pid, c.nombre, c.ip_local, c.puerto_local,
                        c.ip_remota, c.puerto_remoto, c.estado, c.reputacion),
                tags=tag,
            )
        self._hay_ip_maliciosa = hay_ip_maliciosa

    # -- Consulta manual estilo Shodan (bajo demanda, doble clic en una IP) --

    def _on_doble_click_conexion(self, event) -> None:
        sel = self.tree_conexiones.selection()
        if not sel:
            return
        valores = self.tree_conexiones.item(sel[0])['values']
        ip_remota = str(valores[4])
        self.consultar_shodan(ip_remota)

    def consultar_shodan(self, ip: str) -> None:
        """Consulta puntual de huella de red pública (puertos abiertos,
        organización, hostnames) vía Shodan. Es deliberadamente manual y no
        automática: la cuota gratuita de Shodan es muy limitada, a diferencia
        de VT que sí corre en el bucle continuo."""
        if not SHODAN_API_KEY:
            messagebox.showwarning(
                "Sin API Key de Shodan",
                "Configura tu API key de Shodan con el botón '🔑 Configurar Shodan'\n"
                "de la barra de herramientas, o mediante la variable de entorno\n"
                "SHODAN_API_KEY.\n\n(Obtén una key gratuita en https://www.shodan.io)"
            )
            return

        with self._cache_lock:
            if ip in self.shodan_cache:
                self._mostrar_resultado_shodan(ip, self.shodan_cache[ip])
                return

        def worker() -> None:
            try:
                resp = requests.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": SHODAN_API_KEY}, timeout=10,
                )
                if resp.status_code == 200:
                    data = resp.json()
                    resumen = {
                        "puertos": data.get("ports", []),
                        "org": data.get("org", "desconocida"),
                        "pais": data.get("country_name", "desconocido"),
                        "hostnames": data.get("hostnames", []),
                    }
                elif resp.status_code == 404:
                    resumen = {"error": "IP no encontrada en el índice de Shodan"}
                elif resp.status_code == 401:
                    resumen = {"error": "API key de Shodan inválida"}
                else:
                    resumen = {"error": f"HTTP {resp.status_code}"}
            except requests.exceptions.RequestException as e:
                resumen = {"error": str(e)}

            with self._cache_lock:
                self.shodan_cache[ip] = resumen
                guardar_cache_generico(SHODAN_CACHE_FILE, self.shodan_cache)
            self.after(0, lambda: self._mostrar_resultado_shodan(ip, resumen))

        self._executor.submit(worker)

    def _mostrar_resultado_shodan(self, ip: str, info: dict) -> None:
        if "error" in info:
            messagebox.showinfo("Shodan", f"{ip}: {info['error']}")
            return
        texto = (
            f"IP: {ip}\n"
            f"Organización: {info['org']}\n"
            f"País: {info['pais']}\n"
            f"Puertos abiertos: {', '.join(map(str, info['puertos'])) or 'ninguno reportado'}\n"
            f"Hostnames: {', '.join(info['hostnames']) or '—'}"
        )
        messagebox.showinfo("Información Shodan", texto)

    # -- Loop principal -------------------------------------------------

    def actualizar_datos(self) -> None:
        procesos: list[ProcesoInfo] = []
        pids_actuales: set[int] = set()
        nombres_por_pid: dict[int, str] = {}

        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            pid = proc.info['pid']
            pids_actuales.add(pid)
            nombres_por_pid[pid] = proc.info.get('name') or "?"
            try:
                if pid not in self.proc_instances:
                    p_obj = psutil.Process(pid)
                    p_obj.cpu_percent(interval=None)  # ceba la medición, se descarta
                    self.proc_instances[pid] = p_obj
                p_obj = self.proc_instances[pid]

                cpu = p_obj.cpu_percent(interval=None)
                mem = p_obj.memory_info().rss / (1024 * 1024)
                ruta = (proc.info.get("exe") or "").lower()
                if not ruta:
                    continue
                es_sosp = any(r in ruta for r in RUTAS_SOSPECHOSAS if r)
                if self.solo_sospechosos.get() and not es_sosp:
                    continue

                filtro = self.filtro_texto.get().strip().lower()
                if filtro and filtro not in str(pid) and filtro not in proc.info['name'].lower() and filtro not in ruta:
                    continue

                procesos.append(ProcesoInfo(pid, proc.info['name'], cpu, mem, ruta, es_sosp))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # limpiar procesos que ya no existen
        for pid_muerto in set(self.proc_instances) - pids_actuales:
            del self.proc_instances[pid_muerto]

        procesos.sort(key=lambda x: x.cpu, reverse=True)

        # Recordar qué PID estaba seleccionado ANTES de reconstruir la tabla,
        # porque el refresco automático borra y vuelve a insertar todas las
        # filas cada ciclo (y con eso, tkinter pierde la selección).
        pid_seleccionado: Optional[int] = None
        sel_actual = self.tree.selection()
        if sel_actual:
            try:
                pid_seleccionado = int(self.tree.item(sel_actual[0])['values'][0])
            except (IndexError, ValueError, TypeError):
                pid_seleccionado = None

        self.tree.delete(*self.tree.get_children())
        item_por_pid: dict[int, str] = {}
        filas_registro: list[tuple] = []
        hay_malicioso = False
        for p in procesos[:20]:
            with self._cache_lock:
                f_hash = self.hash_cache.get(p.ruta)
                if f_hash and f_hash in self._en_cola_vt:
                    vt_info = "En cola (verificando)..."
                else:
                    vt_info = self.vt_cache.get(f_hash, "Analizando...") if f_hash else "Calculando..."
                ya_encolado = p.ruta in self._en_proceso

            tag = ()
            if vt_info == "MALICIOSO":
                tag = ('malicioso_a',)
                hay_malicioso = True
            elif p.sospechoso:
                tag = ('sospechoso',)

            hash_corto = f_hash[:10] if f_hash else "..."
            item_id = self.tree.insert(
                "", "end",
                values=(p.pid, p.nombre, f"{p.cpu:.1f}%", f"{p.mem:.1f} MB",
                        hash_corto, vt_info, p.ruta),
                tags=tag,
            )
            item_por_pid[p.pid] = item_id
            filas_registro.append((p.pid, p.nombre, f"{p.cpu:.1f}%", f"{p.mem:.1f} MB", hash_corto, vt_info, p.ruta))

            if not f_hash and not ya_encolado:
                with self._cache_lock:
                    self._en_proceso.add(p.ruta)
                self._executor.submit(self.procesar_seguridad, p.ruta, p.nombre)

        # Restaurar la selección si el proceso sigue vivo y visible en esta
        # pasada (si terminó o salió del top 20, simplemente no hay nada que
        # restaurar y la selección queda vacía, como es esperable).
        if pid_seleccionado is not None and pid_seleccionado in item_por_pid:
            item_id = item_por_pid[pid_seleccionado]
            self.tree.selection_set(item_id)
            self.tree.focus(item_id)

        # -- Conexiones de red: una consulta global, luego se mapean por PID --
        conexiones = self._recolectar_conexiones(nombres_por_pid)
        self._actualizar_tabla_conexiones(conexiones)

        # Correlación: si un proceso YA marcado como malicioso por hash además
        # mantiene una conexión saliente activa, es la señal más urgente de
        # todas (ejecutable dañino + tráfico en vivo), así que fuerza la alerta.
        pids_maliciosos_por_hash = {
            p.pid for p in procesos
            if self.vt_cache.get(self.hash_cache.get(p.ruta, ""), "") == "MALICIOSO"
        }
        conexion_de_proceso_malicioso = any(c.pid in pids_maliciosos_por_hash for c in conexiones)

        hay_alerta = hay_malicioso or self._hay_ip_maliciosa or conexion_de_proceso_malicioso
        self._hay_malicioso = hay_alerta
        self._monitor_label.config(
            text=("⚠ AMENAZA DETECTADA" if hay_alerta else "Monitoreando..."),
            fg=(self.COLOR_DANGER if hay_alerta else self.COLOR_HEADER_ACCENT),
        )

        self.status_bar.config(
            text=f"🖥 {len(procesos)} procesos visibles   ·   🧬 {len(self.vt_cache)} hashes en caché VT   ·   "
                 f"🌐 {len(conexiones)} conexiones activas · {len(self.ip_cache)} IPs en caché   ·   "
                 f"{'🔑 API key OK' if API_KEY else '⚠ sin API key'}"
        )

        # Registro sincronizado: reescribe registro_actualizado.txt cada
        # REGISTRO_SYNC_SECONDS con el estado actual de la tabla.
        ahora = time.monotonic()
        if ahora - self._ultimo_registro_sync >= REGISTRO_SYNC_SECONDS:
            self._ultimo_registro_sync = ahora
            self._executor.submit(self._escribir_registro_sincronizado, filas_registro)

        # Verificación automática: cada AUTO_RETRY_SECONDS, reintenta solo
        # los hashes que quedaron pendientes (sin necesidad de botón manual).
        if API_KEY and ahora - self._ultimo_auto_reintento >= AUTO_RETRY_SECONDS:
            self._ultimo_auto_reintento = ahora
            self._reanalizar_pendientes(silencioso=True)

        intervalo = self.intervalo_ms.get()
        self._animar_progreso_ciclo(0, intervalo)
        self.after(intervalo, self.actualizar_datos)

    def _animar_progreso_ciclo(self, paso: int, intervalo_total: int) -> None:
        """Llena la barra de progreso de forma suave durante el intervalo
        hasta el próximo escaneo, dando sensación de actividad continua."""
        pasos_totales = 20
        try:
            self.progreso_ciclo["value"] = min(100, (paso / pasos_totales) * 100)
        except tk.TclError:
            return
        if paso < pasos_totales:
            self.after(max(50, intervalo_total // pasos_totales), lambda: self._animar_progreso_ciclo(paso + 1, intervalo_total))

    def terminar_proceso(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        pid = self.tree.item(sel[0])['values'][0]
        if not messagebox.askyesno("Confirmar", f"¿Terminar el proceso {pid}?"):
            return
        try:
            psutil.Process(pid).terminate()
            logger.info("Proceso %s terminado por el usuario", pid)
            messagebox.showinfo("Info", f"Proceso {pid} finalizado.")
        except psutil.NoSuchProcess:
            messagebox.showwarning("Aviso", "El proceso ya no existe.")
        except psutil.AccessDenied:
            messagebox.showerror("Error", "Permiso denegado para terminar este proceso.")
        except Exception as e:
            logger.exception("Error terminando proceso %s", pid)
            messagebox.showerror("Error", str(e))

    # -- Menú contextual (clic derecho) sobre la tabla de procesos -----------

    def _mostrar_menu_contextual_proceso(self, event) -> None:
        """Selecciona la fila bajo el cursor (si el clic derecho cayó sobre
        una fila distinta a la ya seleccionada) y despliega el menú
        contextual justo en esa posición."""
        fila = self.tree.identify_row(event.y)
        if not fila:
            return  # clic derecho en zona vacía: no hay proceso que ofrecer
        self.tree.selection_set(fila)
        self.tree.focus(fila)
        try:
            self._menu_contextual_proceso.tk_popup(event.x_root, event.y_root)
        finally:
            self._menu_contextual_proceso.grab_release()

    def _valor_seleccionado(self, indice_columna: int) -> Optional[str]:
        sel = self.tree.selection()
        if not sel:
            return None
        valores = self.tree.item(sel[0])['values']
        if indice_columna >= len(valores):
            return None
        return str(valores[indice_columna])

    def _copiar_hash_seleccionado(self) -> None:
        # columnas: PID, Nombre, CPU %, Memoria (MB), Hash (SHA256), Veredicto VT, Ruta
        h = self._valor_seleccionado(4)
        if not h or h == "...":
            messagebox.showinfo("Info", "Aún no hay hash calculado para este proceso.")
            return
        self.clipboard_clear()
        self.clipboard_append(h)
        self.status_bar.config(text=f"Hash copiado al portapapeles: {h}")

    def _copiar_ruta_seleccionada(self) -> None:
        ruta = self._valor_seleccionado(6)
        if not ruta:
            return
        self.clipboard_clear()
        self.clipboard_append(ruta)
        self.status_bar.config(text=f"Ruta copiada al portapapeles: {ruta}")

    def _mostrar_detalles_proceso(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        valores = self.tree.item(sel[0])['values']
        pid, nombre, cpu, mem, hash_corto, veredicto, ruta = (list(valores) + [""] * 7)[:7]
        texto = (
            f"PID: {pid}\n"
            f"Nombre: {nombre}\n"
            f"CPU: {cpu}\n"
            f"Memoria: {mem}\n"
            f"Hash (SHA256, parcial): {hash_corto}\n"
            f"Veredicto VirusTotal: {veredicto}\n"
            f"Ruta: {ruta}"
        )
        messagebox.showinfo(f"Detalles del proceso {pid}", texto)

    def destroy(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
        guardar_cache_disco(self.vt_cache)
        guardar_cache_generico(IP_CACHE_FILE, self.ip_cache)
        guardar_cache_generico(SHODAN_CACHE_FILE, self.shodan_cache)
        super().destroy()


def probar_conexion_vt(file_hash: str) -> None:
    """
    Prueba rápida de conexión a la API de VirusTotal para un hash de archivo.
    Usa VT_API_KEY desde la variable de entorno (nunca hardcodeada).

    Uso:
        python hids_pro.py --test-vt <sha256_del_archivo>
    """
    if not API_KEY:
        print("ERROR: no se encontró VT_API_KEY en las variables de entorno.")
        print('Configúrala con:  setx VT_API_KEY "tu_api_key_aqui"  (Windows)')
        return

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"accept": "application/json", "x-apikey": API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        print(f"Status: {response.status_code}")
        print(response.text)
    except requests.exceptions.RequestException as e:
        print(f"Error de conexión: {e}")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--test-vt":
        probar_conexion_vt(sys.argv[2])
    else:
        app = HIDSPro()
        app.mainloop()

# ---------------------------------------------------------------------------
# CÓMO EJECUTARLO
# ---------------------------------------------------------------------------
# 1. Configura tu API key de VirusTotal como variable de entorno (NUNCA en
#    el código):
#       Windows (PowerShell):  $env:VT_API_KEY = "tu_api_key_aqui"
#       Windows (CMD):         set VT_API_KEY=tu_api_key_aqui
#       Linux/Mac:             export VT_API_KEY="tu_api_key_aqui"
# 2. (Opcional) Para la consulta manual estilo Shodan sobre una IP remota
#    (doble clic en la tabla de conexiones), configúrala desde la propia UI
#    con el botón "🔑 Configurar Shodan", o por variable de entorno:
#       Windows (PowerShell):  $env:SHODAN_API_KEY = "tu_api_key_aqui"
#       Linux/Mac:             export SHODAN_API_KEY="tu_api_key_aqui"
# 3. Ejecuta:  python hids_pro.py
# 4. Logs en:        ~/.hids_pro/hids_pro.log
#    Caché VT (hash): ~/.hids_pro/vt_cache.json
#    Caché VT (IP):   ~/.hids_pro/ip_cache.json
#    Caché Shodan:    ~/.hids_pro/shodan_cache.json