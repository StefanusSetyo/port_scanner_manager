import faulthandler
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog
import sqlite3
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import os

# ─────────────────────────────────────────────────────────────────
# PLATFORM OPTIMIZATION (Linux-specific worker limiting)
# ─────────────────────────────────────────────────────────────────
def get_safe_worker_count():
    cpu_count = os.cpu_count() or 4
    if sys.platform == 'linux':
        return min(10, max(4, cpu_count // 2))  # ← max 10 di Linux
    return min(50, max(10, cpu_count * 4))      # ← boleh 50 di Windows

SAFE_MAX_WORKERS = get_safe_worker_count()
faulthandler.enable()

try:
    import routeros_api
except (ImportError, Exception) as e:
    print(f"❌ Error importing routeros-api: {e}")
    print("Install dengan: pip install routeros-api")
    sys.exit(1)

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain", 80: "http", 110: "pop3", 143: "imap",
    443: "https", 993: "imaps", 995: "pop3s", 3306: "mysql",
    3389: "ms-wbt-server", 5432: "postgresql", 8080: "http-alt",
    8291: "winbox", 8728: "api", 8729: "api-ssl",
}

PORT_VULNERABILITY_DB = {
    21: (
        "KRITIS", "FTP (Plaintext)",
        "FTP mengirim kredensial dan data tanpa enkripsi. Rentan terhadap "
        "sniffing, brute-force, dan serangan bounce. CVE: CVE-2010-4221, CVE-2011-2523.",
        ["Nonaktifkan FTP, ganti dengan SFTP (port 22) atau FTPS.",
         "Jika wajib, batasi akses dengan firewall (whitelist IP).",
         "Aktifkan rate-limiting login."]
    ),
    23: (
        "KRITIS", "Telnet (Plaintext)",
        "Telnet mengirim semua data termasuk password dalam plaintext.",
        ["Nonaktifkan Telnet segera.",
         "Gunakan SSH (port 22) sebagai pengganti.",
         "Blokir port 23 di firewall perimeter."]
    ),
    3389: (
        "KRITIS", "RDP (Remote Desktop)",
        "RDP menjadi target ransomware dan brute-force (CVE-2019-0708, CVE-2019-1182).",
        ["Jangan ekspos RDP langsung ke internet, gunakan VPN.",
         "Aktifkan Network Level Authentication (NLA).",
         "Ubah port default, aktifkan 2FA, batasi akses IP."]
    ),
    22: (
        "TINGGI", "SSH",
        "SSH aman, namun port 22 terbuka ke internet menjadi sasaran brute-force.",
        ["Nonaktifkan autentikasi password, gunakan SSH key.",
         "Nonaktifkan login root langsung.",
         "Ubah port SSH ke non-standar, pasang fail2ban, batasi IP."]
    ),
    80: (
        "TINGGI", "HTTP (Plaintext)",
        "HTTP tidak terenkripsi, rentan terhadap MITM dan session hijacking.",
        ["Redirect semua traffic HTTP ke HTTPS (port 443).",
         "Implementasikan HSTS.",
         "Jika hanya admin panel, batasi akses via firewall."]
    ),
    8291: (
        "TINGGI", "Winbox (MikroTik)",
        "CVE-2018-14847 memungkinkan pembacaan file kredensial tanpa autentikasi.",
        ["Batasi akses Winbox hanya dari IP manajemen.",
         "Update RouterOS ke versi terbaru.",
         "Gunakan SSH atau API-SSL, firewall rule hanya dari IP tertentu."]
    ),
    8728: (
        "TINGGI", "MikroTik API (Plaintext)",
        "API tanpa enkripsi mengirim kredensial dalam plaintext.",
        ["Gunakan API-SSL (port 8729).",
         "Nonaktifkan API plaintext jika tidak diperlukan.",
         "Batasi akses hanya dari IP server manajemen."]
    ),
    3306: (
        "TINGGI", "MySQL/MariaDB",
        "Database terbuka ke internet adalah target utama eksfiltrasi data.",
        ["Jangan ekspos MySQL langsung ke internet.",
         "Bind MySQL ke localhost (bind-address = 127.0.0.1).",
         "Gunakan SSH tunnel atau VPN."]
    ),
    5432: (
        "TINGGI", "PostgreSQL",
        "PostgreSQL terbuka rentan brute-force dan konfigurasi pg_hba.conf lemah.",
        ["Bind PostgreSQL hanya ke localhost.",
         "Gunakan SSH tunnel.",
         "Konfigurasi pg_hba.conf ketat, hindari 'trust'."]
    ),
    25: (
        "SEDANG", "SMTP",
        "SMTP terbuka dapat menjadi open relay dan sasaran user enumeration.",
        ["Pastikan bukan open relay.",
         "Aktifkan SMTP AUTH.",
         "Implementasikan SPF, DKIM, DMARC."]
    ),
    53: (
        "SEDANG", "DNS",
        "DNS terbuka bisa dieksploitasi untuk DDoS amplification dan zone transfer.",
        ["Nonaktifkan recursion dari luar.",
         "Batasi zone transfer.",
         "Aktifkan rate-limiting."]
    ),
    110: (
        "SEDANG", "POP3 (Plaintext)",
        "POP3 mengirim kredensial email plaintext.",
        ["Gunakan POP3S (port 995).",
         "Nonaktifkan POP3 plaintext."]
    ),
    143: (
        "SEDANG", "IMAP (Plaintext)",
        "IMAP mengirim kredensial email plaintext.",
        ["Gunakan IMAPS (port 993).",
         "Nonaktifkan IMAP plaintext."]
    ),
    8080: (
        "SEDANG", "HTTP Alternatif",
        "Port 8080 sering untuk admin panel tanpa enkripsi.",
        ["Gunakan autentikasi kuat, pertimbangkan HTTPS.",
         "Batasi akses via firewall."]
    ),
    443: (
        "RENDAH", "HTTPS",
        "HTTPS aman jika konfigurasi TLS tepat.",
        ["Pastikan TLS 1.2/1.3.",
         "Nonaktifkan cipher lemah (RC4, DES, 3DES).",
         "Terbitkan dan perbarui sertifikat."]
    ),
    8729: (
        "RENDAH", "MikroTik API-SSL",
        "API MikroTik terenkripsi, tetap perlu dibatasi akses.",
        ["Batasi akses hanya dari IP manajemen.",
         "Pastikan sertifikat SSL valid."]
    ),
    993: (
        "RENDAH", "IMAPS",
        "IMAP terenkripsi, pastikan konfigurasi TLS benar.",
        ["Gunakan TLS 1.2/1.3, nonaktifkan fallback plaintext."]
    ),
    995: (
        "RENDAH", "POP3S",
        "POP3 terenkripsi, pastikan konfigurasi TLS benar.",
        ["Gunakan TLS 1.2/1.3, nonaktifkan fallback plaintext."]
    ),
}

RISK_ORDER = {"KRITIS": 0, "TINGGI": 1, "SEDANG": 2, "RENDAH": 3}

def analyze_port_risks(daftar_port_terbuka):
    daftar_temuan = []
    for nomor_port in daftar_port_terbuka:
        if nomor_port in PORT_VULNERABILITY_DB:
            tingkat_risiko, label_risiko, deskripsi, langkah_mitigasi = PORT_VULNERABILITY_DB[nomor_port]
            nama_service = COMMON_SERVICES.get(nomor_port, "unknown")
            daftar_temuan.append({
                "port": nomor_port,
                "service": nama_service,
                "level": tingkat_risiko,
                "label": label_risiko,
                "description": deskripsi,
                "mitigations": langkah_mitigasi,
            })
    daftar_temuan.sort(key=lambda temuan: RISK_ORDER.get(temuan["level"], 99))
    return daftar_temuan

def scan_satu_port(host, nomor_port, timeout=2.0):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as koneksi:
            koneksi.settimeout(timeout)
            waktu_mulai = time.perf_counter()
            hasil_koneksi = koneksi.connect_ex((host, nomor_port))
            waktu_tempuh = time.perf_counter() - waktu_mulai
        if hasil_koneksi == 0:
            return nomor_port, 'open', waktu_tempuh
        else:
            import errno
            if hasil_koneksi in (errno.ECONNREFUSED, 111):
                return nomor_port, 'closed', None
            return nomor_port, 'filtered', None
    except socket.timeout:
        return nomor_port, 'filtered', None
    except OSError:
        return nomor_port, 'filtered', None
    except Exception:
        return nomor_port, 'filtered', None


def deteksi_vendor(daftar_port_terbuka):
    port_khas_mikrotik = {8291, 8728, 8729}
    if port_khas_mikrotik.intersection(daftar_port_terbuka):
        return "MikroTik"
    if 22 in daftar_port_terbuka or 3389 in daftar_port_terbuka:
        return "Linux/Windows (SSH/RDP)"
    return "Unknown OS"

class SecurityNotificationDialog(tk.Toplevel):

    WARNA_LEVEL = {
        "KRITIS": "#e74c3c",
        "TINGGI": "#e67e22",
        "SEDANG": "#f39c12",
        "RENDAH": "#27ae60",
    }
    IKON_LEVEL = {
        "KRITIS": "🔴",
        "TINGGI": "🟠",
        "SEDANG": "🟡",
        "RENDAH": "🟢",
    }

    def __init__(self, parent, title, action_desc, findings, confirm_label="OK, Lanjutkan", 
                 extra_warning=None, on_confirm=None, on_cancel=None, tampilkan_batal=True):
        super().__init__(parent)
        self.title(title)
        self.resizable(True, True)
        self.transient(parent)

        self._on_confirm = on_confirm
        self._on_cancel  = on_cancel

        warna_latar_gelap = "#1e272e"
        warna_latar_panel = "#2d3436"
        warna_teks_utama  = "#dfe6e9"
        self.configure(bg=warna_latar_gelap)

        # ── 1. Header (top) ──────────────────────────────────────
        bingkai_header = tk.Frame(self, bg=warna_latar_panel, pady=10)
        bingkai_header.pack(fill="x", side="top")

        tk.Label(
            bingkai_header,
            text="🛡️  Analisis Keamanan & Rekomendasi",
            font=("Segoe UI", 12, "bold"),
            bg=warna_latar_panel, fg="#74b9ff"
        ).pack()

        tk.Label(
            bingkai_header,
            text=action_desc,
            font=("Segoe UI", 9),
            bg=warna_latar_panel, fg="#b2bec3",
            wraplength=580, justify="center"
        ).pack(pady=(2, 0))

        # 2. Peringatan tambahan (top, opsional)
        if extra_warning:
            bingkai_peringatan = tk.Frame(self, bg="#c0392b", pady=5, padx=12)
            bingkai_peringatan.pack(fill="x", side="top", padx=10, pady=(6, 0))
            tk.Label(
                bingkai_peringatan,
                text=f"⚠️  {extra_warning}",
                font=("Segoe UI", 9, "bold"),
                bg="#c0392b", fg="white",
                wraplength=560, justify="left"
            ).pack(anchor="w")

        # 3. Tombol aksi (bottom) — pack SEBELUM konten agar selalu terlihat dan tidak tertutup
        bingkai_tombol = tk.Frame(self, bg=warna_latar_panel, pady=10)
        bingkai_tombol.pack(fill="x", side="bottom")

        # Tombol Batal hanya ditampilkan jika tampilkan_batal=True
        if tampilkan_batal:
            tk.Button(
                bingkai_tombol, text="❌ Batal",
                font=("Segoe UI", 10, "bold"), bg="#636e72", fg="white",
                relief="flat", padx=20, pady=6,
                command=self._batalkan
            ).pack(side="right", padx=(5, 15))

        tk.Button(
            bingkai_tombol, text=confirm_label,
            font=("Segoe UI", 10, "bold"), bg="#0984e3", fg="white",
            relief="flat", padx=20, pady=6,
            command=self._konfirmasi
        ).pack(side="right", padx=5)

        # 4. Area konten — Text + Scrollbar MANUAL
        bingkai_konten = tk.Frame(self, bg=warna_latar_gelap)
        bingkai_konten.pack(fill="both", expand=True,
                            side="top", padx=10, pady=(6, 4))

        scrollbar_y = tk.Scrollbar(bingkai_konten, orient="vertical")
        scrollbar_y.pack(side="right", fill="y")

        # tk.Text biasa — BUKAN ScrolledText — aman di Linux
        self.area_teks = tk.Text(
            bingkai_konten,
            font=("Courier", 10),
            bg=warna_latar_panel,
            fg=warna_teks_utama,
            relief="flat",
            borderwidth=0,
            padx=10, pady=8,
            wrap=tk.WORD,
            state="normal",
            cursor="arrow",
            yscrollcommand=scrollbar_y.set,
        )
        self.area_teks.pack(side="left", fill="both", expand=True)
        scrollbar_y.config(command=self.area_teks.yview)

        # Tag warna
        self.area_teks.tag_configure("judul_kritis",   foreground="#e74c3c", font=("Courier", 10, "bold"))
        self.area_teks.tag_configure("judul_tinggi",   foreground="#e67e22", font=("Courier", 10, "bold"))
        self.area_teks.tag_configure("judul_sedang",   foreground="#f39c12", font=("Courier", 10, "bold"))
        self.area_teks.tag_configure("judul_rendah",   foreground="#27ae60", font=("Courier", 10, "bold"))
        self.area_teks.tag_configure("deskripsi",      foreground="#b2bec3", font=("Courier", 9))
        self.area_teks.tag_configure("label_mitigasi", foreground="#74b9ff", font=("Courier", 9, "bold"))
        self.area_teks.tag_configure("isi_mitigasi",   foreground="#dfe6e9", font=("Courier", 9))
        self.area_teks.tag_configure("aman",           foreground="#55efc4", font=("Courier", 10))
        self.area_teks.tag_configure("pemisah",        foreground="#636e72", font=("Courier", 9))

        if findings:
            for nomor_urut, data_temuan in enumerate(findings):
                self._tulis_temuan(data_temuan, nomor_urut > 0)
        else:
            self.area_teks.insert(
                tk.END,
                "✅  Tidak ada kerentanan yang terdeteksi pada port ini.\n",
                "aman"
            )

        self.area_teks.config(state="disabled")

        # 5. Ukuran & posisi
        lebar_dialog  = 640
        tinggi_layar  = parent.winfo_screenheight()
        tinggi_dialog = min(460, int(tinggi_layar * 0.80))
        posisi_x = parent.winfo_rootx() + (parent.winfo_width()  - lebar_dialog)  // 2
        posisi_y = parent.winfo_rooty() + (parent.winfo_height() - tinggi_dialog) // 2
        posisi_y = max(20, posisi_y)
        self.geometry(f"{lebar_dialog}x{tinggi_dialog}+{posisi_x}+{posisi_y}")

        self.protocol("WM_DELETE_WINDOW", self._batalkan)

        # focus_set() aman, tidak seperti focus_force()
        self.after(50, lambda: self.focus_set() if self.winfo_exists() else None)

    def _tulis_temuan(self, data_temuan, tambahkan_pemisah):
        if tambahkan_pemisah:
            self.area_teks.insert(tk.END, "-" * 60 + "\n", "pemisah")

        peta_tag_judul = {
            "KRITIS": "judul_kritis",
            "TINGGI": "judul_tinggi",
            "SEDANG": "judul_sedang",
            "RENDAH": "judul_rendah",
        }
        tag_judul = peta_tag_judul.get(data_temuan["level"], "judul_rendah")
        ikon      = self.IKON_LEVEL.get(data_temuan["level"], "o")

        teks_judul = (
            f"{ikon} Port {data_temuan['port']}/tcp  --  "
            f"{data_temuan['service'].upper()}  [{data_temuan['level']}]\n"
        )
        self.area_teks.insert(tk.END, teks_judul, tag_judul)
        self.area_teks.insert(tk.END, f"\n{data_temuan['description']}\n", "deskripsi")
        self.area_teks.insert(tk.END, "\nRekomendasi Mitigasi:\n", "label_mitigasi")
        for nomor_urut, langkah in enumerate(data_temuan["mitigations"], 1):
            self.area_teks.insert(tk.END, f"  {nomor_urut}. {langkah}\n", "isi_mitigasi")
        self.area_teks.insert(tk.END, "\n")

    def _konfirmasi(self):
        cb = self._on_confirm
        self.destroy()
        if cb:
            cb()

    def _batalkan(self):
        cb = self._on_cancel
        self.destroy()
        if cb:
            cb()

def tampilkan_dialog_keamanan(parent, title, action_desc, daftar_port,
                               confirm_label="OK, Lanjutkan", extra_warning=None,
                               on_confirm=None, on_cancel=None, tampilkan_batal=True):
    daftar_temuan = analyze_port_risks(daftar_port)
    SecurityNotificationDialog(
        parent, title, action_desc, daftar_temuan,
        confirm_label=confirm_label,
        extra_warning=extra_warning,
        on_confirm=on_confirm,
        on_cancel=on_cancel,
        tampilkan_batal=tampilkan_batal,
    )

# ─────────────────────────────────────────────────────────────────
#  KELAS UTAMA GUI
# ─────────────────────────────────────────────────────────────────
class MikroTikScannerGUI:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🔐 MikroTik Port Scanner & Manager")
        self.root.geometry("1100x750")
        self.root.configure(bg='#f0f2f5')

        self.style = ttk.Style()
        self.style.theme_use('clam')
        self.bg = '#f0f2f5'
        self.fg = '#1a1a2e'
        self.primary = '#4a6fa5'
        self.success = '#2ecc71'
        self.danger = '#e74c3c'
        self.warning = '#f39c12'

        self.style.configure('.', font=('Segoe UI', 10))
        self.style.configure('TLabel', background=self.bg, foreground=self.fg)
        self.style.configure('TFrame', background=self.bg)
        self.style.configure('TLabelframe', background=self.bg, foreground=self.fg,
                             bordercolor='#dcdde1', relief='solid', borderwidth=1)
        self.style.configure('TLabelframe.Label', background=self.bg, foreground=self.fg,
                             font=('Segoe UI', 11, 'bold'))
        self.style.configure('TEntry', fieldbackground='white', foreground=self.fg,
                             bordercolor='#ced4da', relief='solid', borderwidth=1)
        self.style.map('TEntry', bordercolor=[('focus', self.primary)])
        self.style.configure('TButton', background=self.primary, foreground='white',
                             borderwidth=0, focusthickness=0, padding=(12, 6))
        self.style.map('TButton', background=[('active', '#3c5a8a'), ('hover', '#3c5a8a')])
        self.style.configure('Danger.TButton', background=self.danger, foreground='white')
        self.style.map('Danger.TButton', background=[('active', '#c0392b'), ('hover', '#c0392b')])
        self.style.configure('TProgressbar', background=self.success, troughcolor='#dfe6e9',
                             bordercolor='#dfe6e9', thickness=8)

        self.api = None
        self.host = None
        self.last_scan_result = []
        self.last_scan_timestamp = ""
        self.last_scan_ip = ""
        self.last_scan_output = None
        self.scanning_in_progress = False
        self.scan_dibatalkan = False   # Flag untuk menghentikan scan dari luar thread

        self.show_filtered = tk.BooleanVar(value=False)

        self.ip_placeholder       = "Contoh: 192.168.88.1"
        self.user_placeholder     = "Username"
        self.pass_placeholder     = "Password"
        self.api_port_placeholder = "8728"
        self.port_range_placeholder = "1-1000 atau 22,80,443,8291"

        # Guard: hanya satu dialog keamanan yang boleh terbuka sekaligus
        self._dialog_aktif = False

        self.init_database()
        self.create_widgets()

    # BASIS DATA 
    def init_database(self):
        koneksi_db = sqlite3.connect('scan_history.db')
        kursor = koneksi_db.cursor()
        kursor.execute('''CREATE TABLE IF NOT EXISTS scan_sessions (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            ip_address TEXT, vendor TEXT, port_range TEXT,
                            timestamp TEXT, duration_sec REAL)''')
        for nama_kolom, tipe_kolom in [('vendor', 'TEXT'), ('port_range', 'TEXT'), ('duration_sec', 'REAL')]:
            try:
                kursor.execute(f"ALTER TABLE scan_sessions ADD COLUMN {nama_kolom} {tipe_kolom}")
            except sqlite3.OperationalError:
                pass
        kursor.execute('''CREATE TABLE IF NOT EXISTS port_results (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            session_id INTEGER, port_number INTEGER,
                            service_name TEXT, status TEXT,
                            FOREIGN KEY (session_id) REFERENCES scan_sessions (id))''')
        koneksi_db.commit()
        koneksi_db.close()

    def simpan_hasil_scan_ke_db(self, alamat_ip, nama_vendor,
                                 daftar_port_terbuka, rentang_port, durasi_detik):
        koneksi_db = sqlite3.connect('scan_history.db')
        kursor = koneksi_db.cursor()
        kursor.execute(
            "INSERT INTO scan_sessions (ip_address, vendor, port_range, timestamp, duration_sec) VALUES (?,?,?,?,?)",
            (alamat_ip, nama_vendor, rentang_port, datetime.now().isoformat(), durasi_detik)
        )
        id_sesi = kursor.lastrowid
        for nomor_port, nama_service, status_port in daftar_port_terbuka:
            kursor.execute(
                "INSERT INTO port_results (session_id, port_number, service_name, status) VALUES (?,?,?,?)",
                (id_sesi, nomor_port, nama_service, status_port)
            )
        koneksi_db.commit()
        koneksi_db.close()

    # ------------------ Placeholder helpers ------------------
    def on_entry_focus_in(self, event, entry_widget, teks_placeholder):
        if entry_widget.get() == teks_placeholder:
            entry_widget.delete(0, tk.END)
            entry_widget.config(foreground=self.fg)

    def on_entry_focus_out(self, event, entry_widget, teks_placeholder):
        if not entry_widget.get():
            entry_widget.insert(0, teks_placeholder)
            entry_widget.config(foreground='grey')

    def on_password_focus_in(self, event):
        if self.pass_entry.get() == self.pass_placeholder:
            self.pass_entry.delete(0, tk.END)
            self.pass_entry.config(foreground=self.fg, show='*')

    def on_password_focus_out(self, event):
        if not self.pass_entry.get():
            self.pass_entry.config(show='')
            self.pass_entry.insert(0, self.pass_placeholder)
            self.pass_entry.config(foreground='grey')

    def ambil_teks_entry(self, entry_widget, teks_placeholder):
        teks = entry_widget.get().strip()
        return "" if teks == teks_placeholder else teks

    # ── Dialog guard: mencegah dua dialog terbuka bersamaan ──────
    def _buka_dialog_keamanan(self, **kwargs):
        if self._dialog_aktif:
            return
        self._dialog_aktif = True

        cb_confirm = kwargs.pop("on_confirm", None)
        cb_cancel  = kwargs.pop("on_cancel", None)

        def _selesai_confirm():
            self._dialog_aktif = False
            if cb_confirm:
                cb_confirm()

        def _selesai_cancel():
            self._dialog_aktif = False
            if cb_cancel:
                cb_cancel()

        tampilkan_dialog_keamanan(
            self.root,
            on_confirm=_selesai_confirm,
            on_cancel=_selesai_cancel,
            **kwargs
        )

    def create_widgets(self):
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.pack(fill="both", expand=True)

        title_frame = ttk.Frame(main_frame)
        title_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(title_frame, text="🔐 MikroTik Port Scanner & Manager",
                  font=('Segoe UI', 16, 'bold'), background=self.bg,
                  foreground=self.primary).pack()

        # Label status koneksi — diperbarui otomatis setiap kali login berhasil atau gagal
        self.label_status_koneksi = ttk.Label(
            title_frame,
            text="⚪ Belum terhubung ke perangkat",
            font=('Segoe UI', 9),
            background=self.bg,
            foreground='#636e72'
        )
        self.label_status_koneksi.pack(pady=(2, 0))

        ttk.Separator(main_frame, orient='horizontal').pack(fill='x', pady=(0, 10))

        input_frame = ttk.LabelFrame(
            main_frame, text="🔌 Koneksi ke Perangkat", padding="12"
        )
        input_frame.pack(fill="x", pady=(0, 15))

        for i in range(8):
            input_frame.columnconfigure(i, weight=0)

        # Baris 0: IP | Port Range | API Port
        ttk.Label(input_frame, text="IP Target:",
                  font=('Segoe UI', 10, 'bold')).grid(row=0, column=0, sticky="w", padx=(0, 5), pady=4)
        self.ip_entry = ttk.Entry(input_frame, width=24, foreground='grey')
        self.ip_entry.grid(row=0, column=1, sticky="w", padx=(0, 15), pady=4)
        self.ip_entry.insert(0, self.ip_placeholder)
        self.ip_entry.bind('<FocusIn>',  lambda e: self.on_entry_focus_in(e,  self.ip_entry, self.ip_placeholder))
        self.ip_entry.bind('<FocusOut>', lambda e: self.on_entry_focus_out(e, self.ip_entry, self.ip_placeholder))

        ttk.Label(input_frame, text="Port Range:",
                  font=('Segoe UI', 10, 'bold')).grid(row=0, column=2, sticky="w", padx=(0, 5), pady=4)
        self.port_range_entry = ttk.Entry(input_frame, width=30, foreground='grey')
        self.port_range_entry.grid(row=0, column=3, sticky="w", padx=(0, 15), pady=4)
        self.port_range_entry.insert(0, self.port_range_placeholder)
        self.port_range_entry.bind('<FocusIn>',  lambda e: self.on_entry_focus_in(e,  self.port_range_entry, self.port_range_placeholder))
        self.port_range_entry.bind('<FocusOut>', lambda e: self.on_entry_focus_out(e, self.port_range_entry, self.port_range_placeholder))

        ttk.Label(input_frame, text="API Port:",
                  font=('Segoe UI', 10, 'bold')).grid(row=0, column=4, sticky="w", padx=(0, 5), pady=4)
        self.api_port_entry = ttk.Entry(input_frame, width=8, foreground='grey')
        self.api_port_entry.grid(row=0, column=5, sticky="w", pady=4)
        self.api_port_entry.insert(0, self.api_port_placeholder)
        self.api_port_entry.bind('<FocusIn>',  lambda e: self.on_entry_focus_in(e,  self.api_port_entry, self.api_port_placeholder))
        self.api_port_entry.bind('<FocusOut>', lambda e: self.on_entry_focus_out(e, self.api_port_entry, self.api_port_placeholder))

        # Baris 1: Username | Password
        ttk.Label(input_frame, text="Username:",
                  font=('Segoe UI', 10, 'bold')).grid(row=1, column=0, sticky="w", padx=(0, 5), pady=4)
        self.user_entry = ttk.Entry(input_frame, width=24, foreground='grey')
        self.user_entry.grid(row=1, column=1, sticky="w", padx=(0, 15), pady=4)
        self.user_entry.insert(0, self.user_placeholder)
        self.user_entry.bind('<FocusIn>',  lambda e: self.on_entry_focus_in(e,  self.user_entry, self.user_placeholder))
        self.user_entry.bind('<FocusOut>', lambda e: self.on_entry_focus_out(e, self.user_entry, self.user_placeholder))

        ttk.Label(input_frame, text="Password:",
                  font=('Segoe UI', 10, 'bold')).grid(row=1, column=2, sticky="w", padx=(0, 5), pady=4)
        self.pass_entry = ttk.Entry(input_frame, width=30, foreground='grey')
        self.pass_entry.grid(row=1, column=3, sticky="w", padx=(0, 15), pady=4)
        self.pass_entry.insert(0, self.pass_placeholder)
        self.pass_entry.bind('<FocusIn>',  self.on_password_focus_in)
        self.pass_entry.bind('<FocusOut>', self.on_password_focus_out)

        # Baris 2: Buttons
        btn_frame = ttk.Frame(input_frame)
        btn_frame.grid(row=2, column=0, columnspan=6, sticky="w", pady=(10, 0))
        self.tombol_scan = ttk.Button(btn_frame, text="🚀 Scan Port",
                   command=self.start_scan) 
        self.tombol_scan.pack(side="left", padx=(0, 8))

        self.tombol_stop = tk.Button(
            btn_frame, text="⏹ Stop Scan",
            font=("Segoe UI", 10, "bold"),
            bg="#e74c3c", fg="white",
            relief="flat", padx=12, pady=4,
            command=self.hentikan_scan,
            state="disabled"
        )
        self.tombol_stop.pack(side="left", padx=(0, 8))

        ttk.Button(btn_frame, text="🔌 Connect & Login",
                   command=self.connect_mikrotik).pack(side="left")

        # Baris 3: Progress
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            input_frame, variable=self.progress_var, maximum=100, style='TProgressbar'
        )
        self.progress_bar.grid(row=3, column=0, columnspan=6, sticky="ew", pady=(12, 5))
        self.progress_label = ttk.Label(input_frame, text="", background=self.bg)
        self.progress_label.grid(row=3, column=6, sticky="w", padx=(10, 0))

        ttk.Separator(main_frame, orient='horizontal').pack(fill='x', pady=5)

        # Frame aksi
        action_frame = ttk.LabelFrame(
            main_frame, text="🛠️ Aksi (Memerlukan Login MikroTik)", padding="15"
        )
        action_frame.pack(fill="x", pady=(0, 15))
        btn_container = ttk.Frame(action_frame)
        btn_container.pack()
        ttk.Button(btn_container, text="📋 Lihat Service",      command=self.tampilkan_daftar_service).pack(side="left", padx=5)
        ttk.Button(btn_container, text="📜 Hasil Scan Terakhir",command=self.tampilkan_hasil_scan_terakhir).pack(side="left", padx=5)
        ttk.Button(btn_container, text="🛡️ Analisis Keamanan",  command=self.tampilkan_analisis_keamanan).pack(side="left", padx=5)
        ttk.Button(btn_container, text="🔒 Tutup Port",          command=self.tutup_port_terpilih).pack(side="left", padx=5)
        ttk.Button(btn_container, text="🔓 Buka Port",           command=self.buka_port_service).pack(side="left", padx=5)
        ttk.Button(btn_container, text="🔧 Ubah Port",           command=self.ubah_port_service).pack(side="left", padx=5)
        ttk.Button(btn_container, text="💾 Simpan Log",          command=self.simpan_log).pack(side="left", padx=5)
        ttk.Button(btn_container, text="❌ Keluar",               command=self.root.quit,
                   style='Danger.TButton').pack(side="left", padx=5)

        # Frame output
        output_frame = ttk.LabelFrame(main_frame, text="📄 Output & Log", padding="10")
        output_frame.pack(fill="both", expand=True)

        filter_frame = ttk.Frame(output_frame)
        filter_frame.pack(fill="x", pady=(0, 5))
        ttk.Checkbutton(filter_frame, text="Tampilkan port filtered",
                        variable=self.show_filtered).pack(side="left", padx=5)

        # FIX: Output utama juga pakai tk.Text + Scrollbar manual
        # (bukan scrolledtext.ScrolledText) untuk konsistensi dan stabilitas
        output_scroll = tk.Scrollbar(output_frame, orient="vertical")
        output_scroll.pack(side="right", fill="y")

        self.output = tk.Text(
            output_frame, height=20, font=("Courier", 10),
            background='#2d3436', foreground='#dfe6e9',
            insertbackground='white', selectbackground=self.primary,
            relief='flat', borderwidth=0, padx=10, pady=10,
            yscrollcommand=output_scroll.set,
        )
        self.output.pack(fill="both", expand=True)
        output_scroll.config(command=self.output.yview)

    def log(self, pesan):
        """Thread-safe log: selalu schedule via after() ke main thread."""
        try:
            if self.root and self.root.winfo_exists():
                self.root.after(0, lambda p=pesan: self._append_log(p))
        except Exception:
            pass

    def _append_log(self, pesan):
        try:
            if self.output and self.root.winfo_exists():
                self.output.insert(tk.END, pesan + "\n")
                self.output.see(tk.END)
        except Exception:
            pass

    def _update_progress(self, persen, text):
        try:
            if self.root.winfo_exists():
                self.progress_var.set(persen)
                self.progress_label.config(text=text)
        except Exception:
            pass

    def tampilkan_hasil_scan_terakhir(self):
        if self.last_scan_output:
            self.output.delete(1.0, tk.END)
            self.output.insert(tk.END, self.last_scan_output)
        else:
            self.log("⚠️ Belum ada hasil scan.")

    def simpan_log(self):
        isi_log = self.output.get("1.0", tk.END).strip()
        if not isi_log:
            messagebox.showinfo("Info", "Tidak ada log untuk disimpan.")
            return
        lokasi_file = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("Log files", "*.log"), ("All files", "*.*")]
        )
        if not lokasi_file:
            return
        try:
            with open(lokasi_file, 'w', encoding='utf-8') as f:
                f.write(isi_log)
            self.log(f"💾 Log berhasil disimpan ke: {lokasi_file}")
        except Exception as error:
            messagebox.showerror("Error", f"Gagal menyimpan file: {error}")

    def connect_mikrotik(self):
        alamat_ip     = self.ambil_teks_entry(self.ip_entry,       self.ip_placeholder)
        nama_user     = self.ambil_teks_entry(self.user_entry,     self.user_placeholder)
        kata_sandi    = self.ambil_teks_entry(self.pass_entry,     self.pass_placeholder)
        teks_port_api = self.ambil_teks_entry(self.api_port_entry, self.api_port_placeholder)

        if not alamat_ip or not nama_user:
            messagebox.showwarning("Peringatan", "IP dan Username harus diisi.")
            return
        try:
            nomor_port_api = int(teks_port_api) if teks_port_api else 8728
        except ValueError:
            messagebox.showerror("Error", "API Port harus angka.")
            return

        self.log(f"🔑 Mencoba login ke {alamat_ip}:{nomor_port_api}...")

        # Reset koneksi lama sebelum mencoba login baru agar tidak ada
        # sisa data atau koneksi lama yang bocor ke sesi berikutnya
        self.api = None

        def proses_login():
            try:
                pool_koneksi = routeros_api.RouterOsApiPool(
                    host=alamat_ip, username=nama_user, password=kata_sandi,
                    port=nomor_port_api, use_ssl=False, plaintext_login=True
                )
                objek_api   = pool_koneksi.get_api()
                nama_router = objek_api.get_resource('/system/identity').get()[0]['name']

                def tampilkan_sukses():
                    # Tutup koneksi lama jika ada sebelum menyimpan yang baru
                    if self.api:
                        try:
                            self.api.get_resource('/quit')
                        except Exception:
                            pass

                    self.api  = objek_api
                    self.host = alamat_ip

                    # Perbarui label status koneksi di header
                    self.label_status_koneksi.config(
                        text=f"🟢 Terhubung ke {nama_router}  ({alamat_ip})",
                        foreground='#27ae60'
                    )

                    self.log(f"✅ BERHASIL LOGIN! Router: {nama_router} ({alamat_ip})")
                    self.log("🔄 Memuat daftar service...")

                    # Otomatis tampilkan service perangkat yang baru login
                    # tanpa perlu klik tombol 'Lihat Service' secara manual
                    self.tampilkan_daftar_service()

                self.root.after(0, tampilkan_sukses)
            except Exception as error:
                pesan_error = str(error)
                if kata_sandi:
                    pesan_error = pesan_error.replace(kata_sandi, '********')

                def tampilkan_error(pesan=pesan_error):
                    self.label_status_koneksi.config(
                        text=f"🔴 Gagal terhubung ke {alamat_ip}",
                        foreground='#e74c3c'
                    )
                    self.log(f"❌ Gagal login: {pesan}")
                    messagebox.showerror("Gagal Login", pesan)

                self.root.after(0, tampilkan_error)

        threading.Thread(target=proses_login, daemon=True).start()

    def parse_port_range(self, teks_rentang_port):
        kumpulan_port = set()
        for bagian in teks_rentang_port.split(','):
            bagian = bagian.strip()
            if '-' in bagian:
                try:
                    port_awal, port_akhir = map(int, bagian.split('-'))
                    kumpulan_port.update(range(port_awal, port_akhir + 1))
                except Exception:
                    pass
            elif bagian.isdigit():
                kumpulan_port.add(int(bagian))
        return sorted(kumpulan_port)

    def hentikan_scan(self):
        if not self.scanning_in_progress:
            return
        self.scan_dibatalkan = True
        self.log("⏹ Permintaan stop diterima — menghentikan scan...")
        self.tombol_stop.config(state="disabled", text="⏳ Menghentikan...")

    # ===================== PEMINDAIAN =====================
    def start_scan(self):
        if self.scanning_in_progress:
            self.log("⚠️ Scan sedang berjalan, tunggu hingga selesai.")
            return

        alamat_ip_target = self.ambil_teks_entry(self.ip_entry, self.ip_placeholder)
        if not alamat_ip_target:
            messagebox.showwarning("Peringatan", "Masukkan IP target.")
            return

        self.host = alamat_ip_target
        jumlah_thread = 50
        batas_waktu   = 2.0

        self.output.delete(1.0, tk.END)
        self.log(f"🚀 Memulai scan pada {alamat_ip_target}")

        teks_rentang_port = self.ambil_teks_entry(self.port_range_entry, self.port_range_placeholder)
        if teks_rentang_port:
            daftar_port_target = self.parse_port_range(teks_rentang_port)
        else:
            daftar_port_target = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995,
                                   3306, 3389, 5432, 8080, 8291, 8728, 8729]
            teks_rentang_port = "default"

        if not daftar_port_target:
            self.log("❌ Tidak ada port yang valid untuk di-scan.")
            return

        total_port = len(daftar_port_target)
        self.scanning_in_progress = True
        self.scan_dibatalkan = False

        # Aktifkan tombol Stop, nonaktifkan tombol Scan
        self.tombol_scan.config(state="disabled")
        self.tombol_stop.config(state="normal", text="⏹ Stop Scan")

        self.root.after(0, lambda: self._update_progress(0, f"0/{total_port}"))

        waktu_mulai_scan = time.time()

        def jalankan_scan():
            peta_service_mikrotik = {}
            if self.api:
                try:
                    daftar_service = self.api.get_resource('/ip/service').get()
                    for service in daftar_service:
                        nomor_port_service = service.get('port')
                        if nomor_port_service:
                            peta_service_mikrotik[int(nomor_port_service)] = service.get('name')
                except Exception:
                    pass

            daftar_hasil = []
            jumlah_sudah_discan = 0

            worker_count = min(jumlah_thread, SAFE_MAX_WORKERS)
            if worker_count < jumlah_thread and sys.platform == 'linux':
                self.root.after(0, lambda: self.log(
                    f"⚠️  Membatasi workers: {jumlah_thread} → {worker_count} "
                    f"(Linux optimization)"
                ))

            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                peta_future_ke_port = {
                    executor.submit(scan_satu_port, alamat_ip_target, nomor_port, batas_waktu): nomor_port
                    for nomor_port in daftar_port_target
                }
                for future in as_completed(peta_future_ke_port):
                    # Cek flag pembatalan — jika True, batalkan semua future yang belum jalan
                    if self.scan_dibatalkan:
                        for future_tersisa in peta_future_ke_port:
                            future_tersisa.cancel()
                        break

                    try:
                        nomor_port, status_port, waktu_tempuh = future.result()
                    except Exception:
                        nomor_port   = peta_future_ke_port[future]
                        status_port  = 'filtered'
                        waktu_tempuh = None

                    nama_service = (peta_service_mikrotik.get(nomor_port)
                                    or COMMON_SERVICES.get(nomor_port, "unknown"))
                    daftar_hasil.append((nomor_port, status_port, nama_service, waktu_tempuh))
                    jumlah_sudah_discan += 1

                    if jumlah_sudah_discan % max(1, total_port // 100) == 0 or jumlah_sudah_discan == total_port:
                        persentase = (jumlah_sudah_discan / total_port) * 100
                        self.root.after(0, lambda p=persentase, s=jumlah_sudah_discan:
                            self._update_progress(p, f"{s}/{total_port} ({p:.1f}%)"))

            # Kembalikan state tombol ke kondisi normal
            def reset_tombol():
                self.tombol_scan.config(state="normal")
                self.tombol_stop.config(state="disabled", text="⏹ Stop Scan")

            # Jika dibatalkan, tampilkan pesan singkat dan keluar
            if self.scan_dibatalkan:
                def tampilkan_dibatalkan():
                    reset_tombol()
                    self.scanning_in_progress = False
                    self.scan_dibatalkan = False
                    jumlah_selesai = len(daftar_hasil)
                    self.log(f"\n⏹ Scan dihentikan. {jumlah_selesai} dari {total_port} port sempat discan.")
                    self._update_progress(0, "Dihentikan")
                    self.root.after(3000, lambda: self._update_progress(0, "")
                        if self.root.winfo_exists() else None)
                self.root.after(0, tampilkan_dibatalkan)
                return

            durasi_scan = time.time() - waktu_mulai_scan
            daftar_hasil.sort(key=lambda baris: baris[0])

            port_terbuka   = [(n, nm, lt) for n, s, nm, lt in daftar_hasil if s == 'open']
            port_terfilter = [(n, nm, lt) for n, s, nm, lt in daftar_hasil if s == 'filtered']
            port_tertutup  = [(n, nm, lt) for n, s, nm, lt in daftar_hasil if s == 'closed']

            daftar_latency_valid = [lt for _, _, lt in port_terbuka if lt]
            rata_rata_latency = (sum(daftar_latency_valid) / len(daftar_latency_valid)
                                 if daftar_latency_valid else None)

            def tampilkan_hasil():
                reset_tombol()
                tampilkan_filtered = self.show_filtered.get()

                self.log(f"Scan report for {alamat_ip_target}")
                if rata_rata_latency:
                    self.log(f"Host is up ({rata_rata_latency:.4f}s latency).")
                else:
                    self.log("Host seems down or all ports filtered.")

                if not tampilkan_filtered:
                    if port_tertutup or port_terfilter:
                        self.log(f"Not shown: {len(port_tertutup)} closed, "
                                 f"{len(port_terfilter)} filtered (hidden)")
                else:
                    if port_tertutup:
                        self.log(f"Not shown: {len(port_tertutup)} closed ports")

                self.log(f"\n{'PORT':<12} {'STATE':<10} {'SERVICE'}")
                self.log("-" * 35)

                for nomor_port, status_port, nama_service, _ in daftar_hasil:
                    if status_port == 'closed':
                        continue
                    if not tampilkan_filtered and status_port == 'filtered':
                        continue
                    label_status = 'open' if status_port == 'open' else 'filtered'
                    self.log(f"{str(nomor_port)+'/tcp':<12} {label_status:<10} {nama_service}")

                self.log(f"\n⏱️ Scan selesai dalam {durasi_scan:.2f} detik.")
                self.log(f"📊 Total: {len(port_terbuka)} open, {len(port_terfilter)} filtered, {len(port_tertutup)} closed")

                nama_vendor = deteksi_vendor([n for n, _, _ in port_terbuka])
                self.last_scan_result    = [(n, nm, 'open') for n, nm, _ in port_terbuka]
                self.last_scan_timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.last_scan_ip        = alamat_ip_target

                baris_output = [
                    f"Scan report for {alamat_ip_target}",
                    f"Waktu: {self.last_scan_timestamp}"
                ]
                if rata_rata_latency:
                    baris_output.append(f"Latency: {rata_rata_latency:.4f}s")
                if port_terbuka:
                    baris_output.append("\nPort terbuka:")
                    for n, nm, _ in port_terbuka:
                        baris_output.append(f"  {n}/tcp  open  {nm}")
                if port_terfilter and tampilkan_filtered:
                    baris_output.append("\nPort terfilter:")
                    for n, nm, _ in port_terfilter:
                        baris_output.append(f"  {n}/tcp  filtered  {nm}")
                baris_output.append(f"\nVendor: {nama_vendor}")
                self.last_scan_output = "\n".join(baris_output)

                try:
                    self.simpan_hasil_scan_ke_db(
                        alamat_ip_target, nama_vendor,
                        [(n, nm, 'open') for n, nm, _ in port_terbuka],
                        teks_rentang_port, durasi_scan
                    )
                except Exception as error:
                    self.log(f"⚠️ Gagal menyimpan ke database: {error}")

                daftar_nomor_port_terbuka = [n for n, _, _ in port_terbuka]
                daftar_temuan_risiko = analyze_port_risks(daftar_nomor_port_terbuka)
                if daftar_temuan_risiko:
                    peta_ikon = {"KRITIS": "[KRITIS]", "TINGGI": "[TINGGI]",
                                 "SEDANG": "[SEDANG]", "RENDAH": "[RENDAH]"}
                    jumlah_kritis = sum(1 for t in daftar_temuan_risiko if t["level"] == "KRITIS")
                    jumlah_tinggi = sum(1 for t in daftar_temuan_risiko if t["level"] == "TINGGI")
                    jumlah_sedang = sum(1 for t in daftar_temuan_risiko if t["level"] == "SEDANG")
                    jumlah_rendah = sum(1 for t in daftar_temuan_risiko if t["level"] == "RENDAH")
                    self.log("\n" + "=" * 52)
                    self.log("ANALISIS KEAMANAN OTOMATIS")
                    self.log("=" * 52)
                    self.log(f"Ditemukan {len(daftar_temuan_risiko)} port berisiko:")
                    self.log(f"  Kritis: {jumlah_kritis}  Tinggi: {jumlah_tinggi}  "
                             f"Sedang: {jumlah_sedang}  Rendah: {jumlah_rendah}")
                    self.log("")
                    for temuan in daftar_temuan_risiko:
                        ikon = peta_ikon.get(temuan["level"], "[?]")
                        self.log(f"{ikon} Port {temuan['port']}/tcp "
                                 f"({temuan['service']}) -- {temuan['label']}")
                        for i, langkah in enumerate(temuan["mitigations"], 1):
                            self.log(f"     {i}. {langkah}")
                        self.log("")
                    self.log("Klik '🛡️ Analisis Keamanan' untuk detail lengkap.")
                    self.log("=" * 52)

                self.scanning_in_progress = False
                self._update_progress(100, "Selesai ✅")
                self.root.after(3000, lambda: self._update_progress(0, "")
                    if self.root.winfo_exists() else None)

            self.root.after(0, tampilkan_hasil)

        threading.Thread(target=jalankan_scan, daemon=True).start()

    # ===================== AKSI LAIN =====================
    def tampilkan_analisis_keamanan(self):
        if not self.last_scan_result:
            messagebox.showinfo("Info", "Belum ada hasil scan.\nLakukan scan port terlebih dahulu.")
            return

        daftar_nomor_port = [n for n, _, _ in self.last_scan_result]
        daftar_temuan     = analyze_port_risks(daftar_nomor_port)
        label_host        = self.last_scan_ip or "target"
        deskripsi_aksi    = (
            f"Hasil analisis keamanan untuk {label_host}  "
            f"({self.last_scan_timestamp})\n"
            f"Ditemukan {len(daftar_nomor_port)} port terbuka, "
            f"{len(daftar_temuan)} di antaranya memiliki risiko keamanan."
        )
        # Langsung buat dialog — tidak via after() — karena kita sudah di main thread
        self._buka_dialog_keamanan(
            title="🛡️ Analisis Keamanan -- Hasil Scan",
            action_desc=deskripsi_aksi,
            daftar_port=daftar_nomor_port,
            confirm_label="✅ Tutup",
            tampilkan_batal=False,
            on_confirm=None,
            on_cancel=None,
        )

    def tampilkan_daftar_service(self):
        """Mengambil dan menampilkan daftar service MikroTik beserta status aktif/nonaktifnya.
        Dipanggil otomatis setelah login berhasil, dan bisa dipanggil manual lewat tombol."""
        if not self.api:
            messagebox.showwarning("Peringatan", "Login dulu untuk melihat service MikroTik.")
            return

        # Simpan referensi api saat ini ke variabel lokal agar thread
        # menggunakan koneksi yang benar meski self.api berubah di tengah jalan
        api_saat_ini = self.api

        def ambil_data_service():
            try:
                resource_service = api_saat_ini.get_resource('/ip/service')
                daftar_service   = resource_service.get()

                def tampilkan_ke_output():
                    self.output.delete(1.0, tk.END)
                    self.log("📋 STATUS SERVICE MIKROTIK:")
                    self.log("-" * 40)
                    jumlah_aktif = 0
                    for service in daftar_service:
                        nama_service = service.get('name', '-')
                        nomor_port   = service.get('port', '-')
                        sedang_mati  = service.get('disabled') == 'true'
                        status_aktif = "❌ DISABLED" if sedang_mati else "✅ ENABLED"
                        if not sedang_mati:
                            jumlah_aktif += 1
                        self.log(f"   {nama_service:12} port {nomor_port:5} → {status_aktif}")
                    self.log("-" * 40)
                    self.log(f"   Total: {len(daftar_service)} service, {jumlah_aktif} aktif")

                self.root.after(0, tampilkan_ke_output)
            except Exception as error:
                self.root.after(0, lambda: self.log(f"❌ Gagal mengambil service: {error}"))

        threading.Thread(target=ambil_data_service, daemon=True).start()

    def cari_service_berdasarkan_port(self, nomor_port_dicari):
        try:
            daftar_service = self.api.get_resource('/ip/service').get()
            for service in daftar_service:
                if int(service.get('port', 0)) == nomor_port_dicari:
                    return service.get('name'), service.get('.id') or service.get('id')
        except Exception:
            pass
        return None, None

    def tutup_port_terpilih(self):
        if not self.api:
            messagebox.showwarning("Peringatan", "Login dulu untuk menutup port.")
            return

        teks_input_port = simpledialog.askstring(
            "Tutup Port",
            "Masukkan nomor PORT yang ingin ditutup (pisah koma)\nContoh: 8291,8728,23"
        )
        if not teks_input_port:
            return

        daftar_port_akan_ditutup = [
            int(b.strip()) for b in teks_input_port.split(',') if b.strip().isdigit()
        ]
        if not daftar_port_akan_ditutup:
            self.log("❌ Input tidak valid.")
            return

        label_port = ", ".join(
            f"{p} ({COMMON_SERVICES.get(p, 'unknown')})" for p in daftar_port_akan_ditutup
        )

        def jika_dikonfirmasi():
            def proses_tutup_port():
                resource_service = self.api.get_resource('/ip/service')
                for nomor_port in daftar_port_akan_ditutup:
                    nama_service, id_service = self.cari_service_berdasarkan_port(nomor_port)
                    if not nama_service:
                        self.root.after(0, lambda p=nomor_port:
                            self.log(f"⚠️ Port {p} bukan service TCP MikroTik yang dikenal."))
                        continue
                    try:
                        if id_service:
                            resource_service.set(id=id_service, disabled='true')
                        else:
                            items = resource_service.get(name=nama_service)
                            if items:
                                resource_service.set(id=items[0]['id'], disabled='true')
                        self.root.after(0, lambda nm=nama_service, p=nomor_port:
                            self.log(f"✅ {nm} (port {p}) berhasil DITUTUP."))
                    except Exception as error:
                        self.root.after(0, lambda nm=nama_service, err=error:
                            self.log(f"❌ Gagal menutup {nm}: {err}"))
            threading.Thread(target=proses_tutup_port, daemon=True).start()

        def jika_dibatalkan():
            self.log("⚠️ Aksi tutup port dibatalkan.")

        # FIX: Panggil _buka_dialog_keamanan LANGSUNG (sudah di main thread)
        self._buka_dialog_keamanan(
            title="🔒 Konfirmasi Tutup Port",
            action_desc=(
                f"Anda akan MENUTUP port: {label_port}\n"
                "Berikut analisis risiko port yang akan ditutup:"
            ),
            daftar_port=daftar_port_akan_ditutup,
            confirm_label="🔒 Ya, Tutup Port",
            extra_warning=(
                "Menutup port yang sedang aktif dapat memutus koneksi yang berjalan. "
                "Pastikan Anda memiliki akses alternatif ke perangkat."
            ),
            on_confirm=jika_dikonfirmasi,
            on_cancel=jika_dibatalkan,
        )

    def buka_port_service(self):
        if not self.api:
            messagebox.showwarning("Peringatan", "Login dulu untuk membuka port.")
            return

        def ambil_dan_tampilkan_service_disabled():
            try:
                daftar_semua_service = self.api.get_resource('/ip/service').get()
                daftar_service_mati  = [s for s in daftar_semua_service if s.get('disabled') == 'true']
            except Exception as error:
                self.root.after(0, lambda: self.log(f"❌ Gagal mengambil daftar service: {error}"))
                return

            if not daftar_service_mati:
                self.root.after(0, lambda: self.log("✅ Tidak ada service yang dinonaktifkan."))
                return

            def tampilkan_pilihan_ke_pengguna():
                self.output.delete(1.0, tk.END)
                self.log("🔓 Service yang sedang DINONAKTIFKAN:")
                daftar_nama_dan_port = []
                for i, service in enumerate(daftar_service_mati, 1):
                    nama  = service.get('name')
                    port  = service.get('port', '?')
                    self.log(f"   {i}. {nama} (port {port})")
                    daftar_nama_dan_port.append((nama, port))

                teks_pilihan = simpledialog.askstring(
                    "Buka Port",
                    "Masukkan nomor urut service (pisah koma) atau ketik 'semua':"
                )
                if not teks_pilihan:
                    return

                if teks_pilihan.strip().lower() == "semua":
                    service_terpilih = daftar_nama_dan_port
                else:
                    try:
                        indeks_list = [int(b.strip()) - 1 for b in teks_pilihan.split(",") if b.strip().isdigit()]
                        service_terpilih = [daftar_nama_dan_port[i] for i in indeks_list
                                            if 0 <= i < len(daftar_nama_dan_port)]
                    except Exception:
                        self.log("❌ Input tidak valid.")
                        return

                if not service_terpilih:
                    self.log("❌ Tidak ada service yang dipilih.")
                    return

                daftar_nomor_port_dipilih = []
                for _, teks_port in service_terpilih:
                    try:
                        daftar_nomor_port_dipilih.append(int(teks_port))
                    except (ValueError, TypeError):
                        pass

                label_port = ", ".join(
                    f"{p} ({COMMON_SERVICES.get(p, nm)})"
                    for (nm, _), p in zip(service_terpilih, daftar_nomor_port_dipilih)
                ) if daftar_nomor_port_dipilih else ", ".join(nm for nm, _ in service_terpilih)

                def jika_dikonfirmasi_buka():
                    def proses_buka_port():
                        resource_service = self.api.get_resource('/ip/service')
                        berhasil = 0
                        for nama_service, _ in service_terpilih:
                            try:
                                items = resource_service.get(name=nama_service)
                                if not items:
                                    self.root.after(0, lambda nm=nama_service:
                                        self.log(f"❌ Service {nm} tidak ditemukan."))
                                    continue
                                id_item = items[0].get('.id') or items[0].get('id')
                                resource_service.set(id=id_item, disabled='false')
                                self.root.after(0, lambda nm=nama_service:
                                    self.log(f"✅ {nm} berhasil DIBUKA."))
                                berhasil += 1
                            except Exception as error:
                                self.root.after(0, lambda nm=nama_service, err=error:
                                    self.log(f"❌ Gagal membuka {nm}: {err}"))
                        if berhasil > 0:
                            self.root.after(0, lambda: self.log("\n🔄 Memuat ulang status service..."))
                            self.root.after(200, self.tampilkan_daftar_service)
                    threading.Thread(target=proses_buka_port, daemon=True).start()

                def jika_dibatalkan_buka():
                    self.log("⚠️ Aksi buka port dibatalkan.")

                # FIX: Langsung panggil dari main thread
                self._buka_dialog_keamanan(
                    title="🔓 Konfirmasi Buka Port",
                    action_desc=(
                        f"Anda akan MEMBUKA port: {label_port}\n"
                        "Berikut analisis risiko port yang akan dibuka:"
                    ),
                    daftar_port=daftar_nomor_port_dipilih,
                    confirm_label="🔓 Ya, Buka Port",
                    extra_warning=(
                        "Membuka port berisiko tinggi dapat mengekspos perangkat "
                        "ke serangan dari internet. Pastikan firewall sudah dikonfigurasi."
                    ),
                    on_confirm=jika_dikonfirmasi_buka,
                    on_cancel=jika_dibatalkan_buka,
                )

            self.root.after(0, tampilkan_pilihan_ke_pengguna)

        threading.Thread(target=ambil_dan_tampilkan_service_disabled, daemon=True).start()

    def ubah_port_service(self):
        if not self.api:
            messagebox.showwarning("Peringatan", "Login dulu untuk mengubah port.")
            return

        def ambil_daftar_service():
            try:
                daftar_semua_service = self.api.get_resource('/ip/service').get()
            except Exception as error:
                self.root.after(0, lambda: self.log(f"❌ Gagal mengambil daftar service: {error}"))
                return

            def tampilkan_dan_minta_pilihan():
                self.output.delete(1.0, tk.END)
                self.log("⚙️ Daftar Service yang Dapat Diubah Portnya:")
                daftar_service_bisa_diubah = []
                nama_service_yang_bisa_diubah = ['telnet', 'ftp', 'ssh', 'www', 'www-ssl',
                                                  'api', 'api-ssl', 'winbox']
                for service in daftar_semua_service:
                    nama    = service.get('name')
                    port    = service.get('port', '?')
                    mati    = service.get('disabled') == 'true'
                    if nama in nama_service_yang_bisa_diubah:
                        ikon = 'OFF' if mati else 'ON'
                        self.log(f"   {len(daftar_service_bisa_diubah)+1}. {nama:10} port {port:5} ({ikon})")
                        daftar_service_bisa_diubah.append(service)

                if not daftar_service_bisa_diubah:
                    self.log("Tidak ada service yang dapat diubah.")
                    return

                teks_pilihan = simpledialog.askstring(
                    "Ubah Port",
                    "Masukkan nomor urut service yang akan diubah portnya:"
                )
                if not teks_pilihan:
                    return

                try:
                    idx = int(teks_pilihan.strip()) - 1
                    if idx < 0 or idx >= len(daftar_service_bisa_diubah):
                        self.log("❌ Nomor tidak valid.")
                        return
                    service_terpilih = daftar_service_bisa_diubah[idx]
                except ValueError:
                    self.log("❌ Input harus berupa angka.")
                    return

                nama_terpilih = service_terpilih.get('name')
                port_lama     = service_terpilih.get('port')

                teks_port_baru = simpledialog.askstring(
                    "Port Baru",
                    f"Masukkan port baru untuk {nama_terpilih} (saat ini: {port_lama}):"
                )
                if not teks_port_baru:
                    return

                try:
                    nomor_port_baru = int(teks_port_baru.strip())
                    if not (1 <= nomor_port_baru <= 65535):
                        self.log("❌ Port harus antara 1-65535.")
                        return
                except ValueError:
                    self.log("❌ Port harus berupa angka.")
                    return

                daftar_port_terlibat = []
                try:
                    daftar_port_terlibat.append(int(port_lama))
                except (ValueError, TypeError):
                    pass
                if nomor_port_baru not in daftar_port_terlibat:
                    daftar_port_terlibat.append(nomor_port_baru)

                def jika_dikonfirmasi_ubah():
                    def proses_ubah_port():
                        try:
                            resource_service = self.api.get_resource('/ip/service')
                            items = resource_service.get(name=nama_terpilih)
                            if not items:
                                self.root.after(0, lambda:
                                    self.log(f"❌ Service {nama_terpilih} tidak ditemukan."))
                                return
                            id_item = items[0].get('.id') or items[0].get('id')
                            resource_service.set(id=id_item, port=str(nomor_port_baru))

                            def tampilkan_hasil_ubah():
                                self.log(f"✅ {nama_terpilih} berhasil diubah "
                                         f"dari port {port_lama} ke {nomor_port_baru}.")
                                if nomor_port_baru in PORT_VULNERABILITY_DB:
                                    level, label, _, mitigasi = PORT_VULNERABILITY_DB[nomor_port_baru]
                                    self.log(f"⚠️  Port {nomor_port_baru} ({label}) risiko [{level}].")
                                    for i, langkah in enumerate(mitigasi, 1):
                                        self.log(f"   {i}. {langkah}")
                            self.root.after(0, tampilkan_hasil_ubah)
                        except Exception as error:
                            self.root.after(0, lambda err=error:
                                self.log(f"❌ Gagal mengubah port: {err}"))
                    threading.Thread(target=proses_ubah_port, daemon=True).start()

                def jika_dibatalkan_ubah():
                    self.log("⚠️ Aksi ubah port dibatalkan.")

                # FIX: Langsung panggil dari main thread
                self._buka_dialog_keamanan(
                    title="🔧 Konfirmasi Ubah Port",
                    action_desc=(
                        f"Anda akan mengubah port {nama_terpilih}: "
                        f"{port_lama} → {nomor_port_baru}\n"
                        "Berikut analisis risiko port yang terlibat:"
                    ),
                    daftar_port=daftar_port_terlibat,
                    confirm_label="🔧 Ya, Ubah Port",
                    extra_warning=(
                        f"Mengubah port {nama_terpilih} dapat memutus koneksi aktif. "
                        "Pastikan firewall mengizinkan port baru sebelum melanjutkan."
                    ),
                    on_confirm=jika_dikonfirmasi_ubah,
                    on_cancel=jika_dibatalkan_ubah,
                )

            self.root.after(0, tampilkan_dan_minta_pilihan)

        threading.Thread(target=ambil_daftar_service, daemon=True).start()

    def run(self):
        def on_closing():
            if messagebox.askokcancel("Keluar", "Yakin ingin keluar?"):
                self.root.destroy()
                sys.exit(0)

        self.root.protocol("WM_DELETE_WINDOW", on_closing)
        self.root.mainloop()


if __name__ == "__main__":
    try:
        app = MikroTikScannerGUI()
        app.run()
    except KeyboardInterrupt:
        print("\n⚠️  Application interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
